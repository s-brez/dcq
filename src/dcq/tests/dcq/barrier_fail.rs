#[cfg(target_os = "linux")]
use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, prepare_new_segment, register_tailer_checkpoint_state,
    DcqIdentity, DcqKind, TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL,
};
use dcq::{
    apply_barrier, BarrierBackend, BarrierOperation, CommitMarker, CommitProgress, DcqError,
    DATA_START,
};

#[cfg(target_os = "linux")]
fn identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

fn marker(committed_end_bytes: u64) -> CommitMarker {
    CommitMarker {
        committed_group_id: 3,
        committed_end_bytes,
        committed_candidate_seq: 7,
        committed_replay_seq_next: 5,
        last_unit_crc32c: 1,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    }
}

#[test]
fn hard_stop_on_barrier_fail_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let missing = tmp.path().join("missing-segment");
    let progress = CommitProgress::new(0, DATA_START as u64);
    let err = apply_barrier(
        &missing,
        &BarrierOperation::new(marker(DATA_START as u64), BarrierBackend::Syscall),
        &progress,
    )
    .expect_err("missing segment must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[cfg(target_os = "linux")]
#[test]
fn barrier_writeback_precondition_failure_hard_stop_expected() {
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
    // This metadata boundary needs no market-data population. Assemble the
    // registered checkpoint states so rejection reaches the writeback predicate.
    let target = DATA_START as u64 + 8_192;
    for (tailer, payload) in [
        (
            TAILER_ID_PUBLISHER,
            encode_publisher_checkpoint_payload(1, 7).to_vec(),
        ),
        (
            TAILER_ID_RAW_TERMINAL,
            encode_raw_terminal_checkpoint_payload(7).to_vec(),
        ),
    ] {
        register_tailer_checkpoint_state(&prepared.path, tailer)
            .expect("register tailer")
            .publish(3, 3, target, &payload)
            .expect("publish checkpoint state");
    }
    let progress = CommitProgress::new(0, DATA_START as u64);
    let err = apply_barrier(
        &prepared.path,
        &BarrierOperation::new(marker(DATA_START as u64 + 8_192), BarrierBackend::Syscall),
        &progress,
    )
    .expect_err("missing writeback completed-end cursor must hard-stop");
    assert!(matches!(
        err,
        DcqError::HardStop("writeback_completed_end observation missing before durability fence")
    ));
    assert_eq!(progress.snapshot_acquire(), (0, DATA_START as u64));
}
