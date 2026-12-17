use super::*;

#[test]
fn apply_barrier_registered_state_mode_missing_tailers_hard_stop_expected() {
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
        committed_group_id: 3,
        committed_end_bytes: 16_384,
        committed_candidate_seq: 7,
        committed_replay_seq_next: 5,
        last_unit_crc32c: 1,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: vec![0u8; 640],
    };
    let progress = CommitProgress::new(0, dcq::DATA_START as u64);
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record completed-end cursor");
    let err = apply_barrier_with_registered_tailer_states(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect_err("registered-state mode must reject missing checkpoint state publication");
    assert!(matches!(err, DcqError::HardStop(_)));
}
