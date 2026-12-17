use super::*;

#[test]
fn apply_barrier_cross_thread_owner_violation_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        13,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let publisher = register_tailer_checkpoint_state(&prepared.path, TAILER_ID_PUBLISHER)
        .expect("register publisher");
    let raw = register_tailer_checkpoint_state(&prepared.path, TAILER_ID_RAW_TERMINAL)
        .expect("register raw");
    publisher
        .publish(1, 5, 24_576, &encode_publisher_checkpoint_payload(2, 9))
        .expect("publish publisher");
    raw.publish(1, 5, 24_576, &encode_raw_terminal_checkpoint_payload(9))
        .expect("publish raw");

    let marker = CommitMarker {
        committed_group_id: 5,
        committed_end_bytes: 24_576,
        committed_candidate_seq: 9,
        committed_replay_seq_next: 9,
        last_unit_crc32c: 1,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record completed-end cursor");

    let progress = CommitProgress::new(0, dcq::DATA_START as u64);
    apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker: marker.clone(),
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect("initial barrier on owner thread");

    let path = prepared.path.clone();
    let marker_for_thread = marker.clone();
    let err = std::thread::spawn(move || {
        let progress = CommitProgress::new(0, dcq::DATA_START as u64);
        apply_barrier(
            &path,
            &BarrierOperation {
                marker: marker_for_thread,
                backend: BarrierBackend::Syscall,
            },
            &progress,
        )
        .expect_err("cross-thread barrier apply must hard-stop on owner mismatch")
    })
    .join()
    .expect("thread join");
    assert!(
        matches!(err, DcqError::HardStop(_) | DcqError::FailClosed(_)),
        "unexpected error variant: {err:?}"
    );
}
