use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, apply_barrier,
    encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, mark_segment_header_writeback_dirty,
    prepare_new_segment, register_tailer_checkpoint_state, resolve_barrier_writeback_range_start,
    BarrierBackend, BarrierOperation, CheckpointEntry, CommitMarker, CommitProgress, DcqIdentity,
    DcqKind, DATA_START, SEGMENT_HEADER_BYTES, TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL,
};
#[cfg(target_os = "linux")]
use dcq::{record_writeback_completed_end, DcqError};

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
fn flush_sequence_required() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        7,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let marker = CommitMarker {
        committed_group_id: 3,
        committed_end_bytes: 20_480,
        committed_candidate_seq: 9,
        committed_replay_seq_next: 9,
        last_unit_crc32c: 0x55AA_11EE,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: required_checkpoint_snapshot(20_480, 9),
    };

    let progress = CommitProgress::new(0, DATA_START as u64);
    publish_required_checkpoint_states(&prepared.path, &marker);
    #[cfg(target_os = "linux")]
    {
        let err = apply_barrier(
            &prepared.path,
            &BarrierOperation::new(marker.clone(), BarrierBackend::Syscall),
            &progress,
        )
        .expect_err("barrier must fail without pre-barrier writeback phase");
        assert!(matches!(err, DcqError::HardStop(_)));

        record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
            .expect("record writeback completed-end cursor");
    }
    apply_barrier(
        &prepared.path,
        &BarrierOperation::new(marker, BarrierBackend::Syscall),
        &progress,
    )
    .expect("barrier succeeds after the platform writeback and durability fence sequence");
    assert_eq!(progress.snapshot_acquire(), (3, 20_480));
}

#[test]
fn header_dirty_pages_included_until_successful_barrier_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        8,
        0,
        124,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    // prepare_new_segment dirties SegmentHeader pages and should force writeback
    // coverage to start at byte 0 until the first successful barrier completes.
    let start_before = resolve_barrier_writeback_range_start(&prepared.path).expect("range start");
    assert_eq!(start_before, 0);

    let marker = CommitMarker {
        committed_group_id: 4,
        committed_end_bytes: 24_576,
        committed_candidate_seq: 11,
        committed_replay_seq_next: 11,
        last_unit_crc32c: 0xABCD_1122,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: required_checkpoint_snapshot(24_576, 11),
    };
    let progress = CommitProgress::new(0, DATA_START as u64);
    #[cfg(target_os = "linux")]
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record writeback completed-end cursor");
    publish_required_checkpoint_states(&prepared.path, &marker);
    apply_barrier(
        &prepared.path,
        &BarrierOperation::new(marker, BarrierBackend::Syscall),
        &progress,
    )
    .expect("barrier");

    let start_after = resolve_barrier_writeback_range_start(&prepared.path).expect("range start");
    assert_eq!(start_after, SEGMENT_HEADER_BYTES as u64);

    mark_segment_header_writeback_dirty(&prepared.path).expect("mark header dirty");
    let start_rearmed =
        resolve_barrier_writeback_range_start(&prepared.path).expect("range start re-armed");
    assert_eq!(start_rearmed, 0);
}
