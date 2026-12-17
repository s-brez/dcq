use super::*;

#[test]
fn apply_barrier_profile_required_tailer_missing_fails_closed_expected() {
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
        .publish(1, 1, 16_384, &encode_publisher_checkpoint_payload(1, 2))
        .expect("publish publisher");
    raw.publish(1, 1, 16_384, &encode_raw_terminal_checkpoint_payload(2))
        .expect("publish raw");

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
    let err = apply_barrier_with_required_tailer_ids(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
        &[TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL, 42],
    )
    .expect_err("missing profile-required tailer must fail closed");
    assert!(
        matches!(err, DcqError::FailClosed(_) | DcqError::HardStop(_)),
        "missing profile-required tailer must fail-stop, got: {err}"
    );
}

#[test]
fn apply_barrier_profile_required_tailer_present_expected() {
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
    let profile = register_tailer_checkpoint_state_with_allowed_tailer_ids(
        &prepared.path,
        42,
        &[TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL, 42],
    )
    .expect("register profile tailer");
    publisher
        .publish(1, 1, 16_384, &encode_publisher_checkpoint_payload(1, 2))
        .expect("publish publisher");
    raw.publish(1, 1, 16_384, &encode_raw_terminal_checkpoint_payload(2))
        .expect("publish raw");
    profile
        .publish(1, 1, 16_384, b"profile")
        .expect("publish profile");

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
    apply_barrier_with_required_tailer_ids(
        &prepared.path,
        &BarrierOperation {
            marker: marker.clone(),
            backend: BarrierBackend::Syscall,
        },
        &progress,
        &[TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL, 42],
    )
    .expect("barrier");

    let markers = read_commit_marker_slots(&prepared.path).expect("read marker slots");
    let committed = if marker.slot_index() == 0 {
        markers.slot0
    } else {
        markers.slot1
    };
    let entries = decode_checkpoint_snapshot(&committed.checkpoint_snapshot).expect("decode");
    assert!(entries.iter().any(|entry| entry.tailer_id == 42));
}
