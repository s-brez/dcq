use super::*;

#[test]
fn apply_barrier_rejects_target_before_data_start_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: (dcq::DATA_START as u64).saturating_sub(1),
        committed_candidate_seq: 0,
        committed_replay_seq_next: 0,
        last_unit_crc32c: 0,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, dcq::DATA_START as u64);
    record_writeback_completed_end(&prepared.path, dcq::DATA_START as u64)
        .expect("record completed-end cursor");
    let err = apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect_err("must fail when committed_end_bytes_target < DATA_START");
    assert!(err.to_string().contains("hard-stop"));
}

#[test]
fn apply_barrier_rejects_writeback_coverage_gap_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let marker = CommitMarker {
        committed_group_id: 5,
        committed_end_bytes: 32_768,
        committed_candidate_seq: 11,
        committed_replay_seq_next: 9,
        last_unit_crc32c: 7,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes - 1)
        .expect("record completed-end cursor");
    let progress = CommitProgress::new(0, dcq::DATA_START as u64);

    let err = apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect_err("must hard-stop when writeback completed-end cursor lags durability target");
    assert!(err.to_string().contains("hard-stop"));
}
