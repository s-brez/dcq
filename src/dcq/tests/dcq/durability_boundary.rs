use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, apply_barrier,
    encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, prepare_new_segment, record_writeback_completed_end,
    register_tailer_checkpoint_state, BarrierBackend, BarrierOperation, CheckpointEntry,
    CommitMarker, CommitProgress, DcqIdentity, DcqKind, DATA_START, TAILER_ID_PUBLISHER,
    TAILER_ID_RAW_TERMINAL,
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

fn required_checkpoint_snapshot(committed_end: u64, record_seq: u64) -> Vec<u8> {
    encode_checkpoint_snapshot(&[
        CheckpointEntry {
            tailer_id: TAILER_ID_PUBLISHER,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: encode_publisher_checkpoint_payload(1, record_seq).to_vec(),
        },
        CheckpointEntry {
            tailer_id: TAILER_ID_RAW_TERMINAL,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: encode_raw_terminal_checkpoint_payload(record_seq).to_vec(),
        },
    ])
    .expect("checkpoint snapshot")
}

fn publish_required_checkpoint_states(path: &std::path::Path, marker: &CommitMarker) {
    let epoch = marker.committed_group_id.max(1);
    let seq = marker.committed_group_id.max(1);
    let publisher = register_tailer_checkpoint_state(path, TAILER_ID_PUBLISHER).expect("publisher");
    let raw = register_tailer_checkpoint_state(path, TAILER_ID_RAW_TERMINAL).expect("raw");
    publisher
        .publish(
            epoch,
            seq,
            marker.committed_end_bytes,
            &encode_publisher_checkpoint_payload(1, marker.committed_candidate_seq),
        )
        .expect("publish publisher");
    raw.publish(
        epoch,
        seq,
        marker.committed_end_bytes,
        &encode_raw_terminal_checkpoint_payload(marker.committed_candidate_seq),
    )
    .expect("publish raw");
}

#[test]
fn publish_after_replay_admission_commit_expected() {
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
        committed_end_bytes: DATA_START as u64 + 16_384,
        committed_candidate_seq: 11,
        committed_replay_seq_next: 7,
        last_unit_crc32c: 1,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: required_checkpoint_snapshot(DATA_START as u64 + 16_384, 11),
    };
    let progress = CommitProgress::new(0, DATA_START as u64);
    assert_eq!(progress.snapshot_acquire(), (0, DATA_START as u64));

    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record completed-end cursor");
    publish_required_checkpoint_states(&prepared.path, &marker);
    apply_barrier(
        &prepared.path,
        &BarrierOperation::new(marker.clone(), BarrierBackend::Syscall),
        &progress,
    )
    .expect("barrier");

    assert_eq!(
        progress.snapshot_acquire(),
        (marker.committed_group_id, marker.committed_end_bytes)
    );
}
