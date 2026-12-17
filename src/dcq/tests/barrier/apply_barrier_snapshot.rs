use super::*;

#[test]
fn apply_barrier_snapshot_missing_when_no_registered_tailers_hard_stop_expected() {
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
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, dcq::DATA_START as u64);
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record completed-end cursor");
    let err = apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect_err("missing required committed checkpoint snapshot must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn apply_barrier_snapshot_copies_registered_tailer_states_expected() {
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

    let publisher = register_tailer_checkpoint_state(&prepared.path, TAILER_ID_PUBLISHER)
        .expect("register publisher");
    let raw = register_tailer_checkpoint_state(&prepared.path, TAILER_ID_RAW_TERMINAL)
        .expect("register raw");
    publisher
        .publish(7, 11, 20_480, &encode_publisher_checkpoint_payload(3, 17))
        .expect("publish publisher");
    raw.publish(7, 11, 20_480, &encode_raw_terminal_checkpoint_payload(17))
        .expect("publish raw");

    let marker = CommitMarker {
        committed_group_id: 3,
        committed_end_bytes: 20_480,
        committed_candidate_seq: 7,
        committed_replay_seq_next: 5,
        last_unit_crc32c: 1,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, dcq::DATA_START as u64);
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record completed-end cursor");
    apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker: marker.clone(),
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect("barrier");

    let markers = read_commit_marker_slots(&prepared.path).expect("read marker slots");
    let committed = if marker.slot_index() == 0 {
        markers.slot0
    } else {
        markers.slot1
    };
    assert_eq!(committed.checkpoint_entry_count, 2);

    let entries = decode_checkpoint_snapshot(&committed.checkpoint_snapshot).expect("decode");
    let publisher_entry = entries
        .iter()
        .find(|entry| entry.tailer_id == TAILER_ID_PUBLISHER)
        .expect("publisher entry");
    let raw_entry = entries
        .iter()
        .find(|entry| entry.tailer_id == TAILER_ID_RAW_TERMINAL)
        .expect("raw entry");
    assert_eq!(
        publisher_entry.end_bytes_at_emit,
        committed.committed_end_bytes
    );
    assert_eq!(raw_entry.end_bytes_at_emit, committed.committed_end_bytes);
    assert_eq!(
        decode_publisher_checkpoint_payload(&publisher_entry.payload)
            .expect("publisher payload")
            .accepted_replay_seq_next,
        17
    );
    assert_eq!(
        decode_raw_terminal_checkpoint_payload(&raw_entry.payload).expect("raw payload"),
        17
    );
}

#[test]
fn apply_barrier_snapshot_missing_required_tailer_fails_closed_expected() {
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

    let publisher = register_tailer_checkpoint_state(&prepared.path, TAILER_ID_PUBLISHER)
        .expect("register publisher");
    publisher
        .publish(1, 1, 16_384, &encode_publisher_checkpoint_payload(1, 2))
        .expect("publish publisher");

    let marker = CommitMarker {
        committed_group_id: 3,
        committed_end_bytes: 16_384,
        committed_candidate_seq: 7,
        committed_replay_seq_next: 5,
        last_unit_crc32c: 1,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, dcq::DATA_START as u64);
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record completed-end cursor");
    let err = apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect_err("missing required raw tailer must fail closed");
    assert!(
        matches!(err, DcqError::FailClosed(_) | DcqError::HardStop(_)),
        "missing required raw tailer must fail-stop, got: {err}"
    );
}
