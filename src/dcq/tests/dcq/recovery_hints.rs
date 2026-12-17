use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, apply_barrier,
    encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, prepare_new_segment, record_writeback_completed_end,
    recover_segment_with_config, register_tailer_checkpoint_state, seal_homogeneous_block,
    AppendLimits, AppendRecord, BarrierBackend, BarrierOperation, CheckpointEntry, CommitMarker,
    CommitProgress, DcqIdentity, DcqKind, RecordKind, RecoveryReplaySeed, RecoveryScanConfig,
    RecoveryScanIoBackend, DATA_START, TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL,
    TAILER_ID_REPLAY_INDEX_HINT,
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

fn test_dbn_payload(instrument_id: u32, ts_event_ns: u64) -> Vec<u8> {
    let mut record = vec![0u8; 48];
    record[0] = 12;
    record[1] = 0;
    record[2..4].copy_from_slice(&1u16.to_le_bytes());
    record[4..8].copy_from_slice(&instrument_id.to_le_bytes());
    record[8..16].copy_from_slice(&ts_event_ns.to_le_bytes());
    record
}

fn publish_checkpoint_states_with_hint(
    path: &std::path::Path,
    marker: &CommitMarker,
    replay_index_hint_payload: &[u8],
) {
    let epoch = marker.committed_group_id.max(1);
    let seq = marker.committed_group_id.max(1);
    let publisher = register_tailer_checkpoint_state(path, TAILER_ID_PUBLISHER).expect("publisher");
    let raw = register_tailer_checkpoint_state(path, TAILER_ID_RAW_TERMINAL).expect("raw");
    let replay_index_hint = register_tailer_checkpoint_state(path, TAILER_ID_REPLAY_INDEX_HINT)
        .expect("replay index hint");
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
    replay_index_hint
        .publish(
            epoch,
            seq,
            marker.committed_end_bytes,
            replay_index_hint_payload,
        )
        .expect("publish replay index hint");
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
fn discard_mismatched_hints() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join("p");
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let sealed = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: test_dbn_payload(1, 1),
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 8192,
            block_bytes_total_max: 65536,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("block");
    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&sealed.bytes).expect("write");
    file.sync_all().expect("sync");

    let mut replay_index_hint_payload = [0u8; 40];
    replay_index_hint_payload[0..8].copy_from_slice(&committed_end.to_le_bytes());
    replay_index_hint_payload[8..16].copy_from_slice(&0u64.to_le_bytes());
    replay_index_hint_payload[16..24].copy_from_slice(&0u64.to_le_bytes());
    replay_index_hint_payload[24..32].copy_from_slice(&2u64.to_le_bytes());
    replay_index_hint_payload[32..36].copy_from_slice(&0u32.to_le_bytes());
    replay_index_hint_payload[36..40].copy_from_slice(&0u32.to_le_bytes());

    let snapshot = encode_checkpoint_snapshot(&[
        CheckpointEntry {
            tailer_id: TAILER_ID_PUBLISHER,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: encode_publisher_checkpoint_payload(1, 2).to_vec(),
        },
        CheckpointEntry {
            tailer_id: TAILER_ID_RAW_TERMINAL,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: encode_raw_terminal_checkpoint_payload(2).to_vec(),
        },
        CheckpointEntry {
            tailer_id: TAILER_ID_REPLAY_INDEX_HINT,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: replay_index_hint_payload.to_vec(),
        },
    ])
    .expect("snapshot");

    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: sealed.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 3,
        checkpoint_snapshot: snapshot,
    };
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record writeback completion");
    publish_checkpoint_states_with_hint(&prepared.path, &marker, &replay_index_hint_payload);
    apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &CommitProgress::new(0, DATA_START as u64),
    )
    .expect("barrier");

    let recovered = recover_segment_with_config(
        &prepared.path,
        RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
            ..RecoveryScanConfig::default()
        },
    )
    .expect("recover");
    assert_eq!(
        recovered.audit_trace.hint_reject_reason,
        Some("invalid_hint_reference")
    );
    assert_eq!(
        recovered.audit_trace.replay_seed_source,
        RecoveryReplaySeed::None
    );
}

#[test]
fn optional_checkpoint_none_seed_still_enforces_replay_scan_bound() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join("p");
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let sealed = seal_homogeneous_block(
        1,
        0,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: test_dbn_payload(1, 1),
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 8192,
            block_bytes_total_max: 65536,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("block");
    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&sealed.bytes).expect("write");
    file.sync_all().expect("sync");

    let snapshot = encode_checkpoint_snapshot(&[
        CheckpointEntry {
            tailer_id: TAILER_ID_PUBLISHER,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: encode_publisher_checkpoint_payload(1, 1).to_vec(),
        },
        CheckpointEntry {
            tailer_id: TAILER_ID_RAW_TERMINAL,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: encode_raw_terminal_checkpoint_payload(1).to_vec(),
        },
    ])
    .expect("snapshot");
    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 1,
        committed_replay_seq_next: 0,
        last_unit_crc32c: sealed.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: snapshot,
    };
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record writeback completion");
    publish_required_checkpoint_states(&prepared.path, &marker);
    apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &CommitProgress::new(0, DATA_START as u64),
    )
    .expect("barrier");

    let err = recover_segment_with_config(
        &prepared.path,
        RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            replay_recovery_scan_bytes_max: 1,
            scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
            ..RecoveryScanConfig::default()
        },
    )
    .expect_err("none seed must still obey replay_recovery_scan_bytes_max");
    assert!(err
        .to_string()
        .contains("replay reconstruction exceeded bounded scan window"));
}
