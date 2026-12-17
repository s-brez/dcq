use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, apply_barrier,
    decode_checkpoint_snapshot, encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, prepare_new_segment, read_commit_marker_slots,
    record_writeback_completed_end, register_tailer_checkpoint_state, seal_homogeneous_block,
    AppendLimits, AppendRecord, BarrierBackend, BarrierOperation, CheckpointEntry, CommitMarker,
    CommitProgress, DcqError, DcqIdentity, DcqKind, RecordKind, DATA_START, TAILER_ID_PUBLISHER,
    TAILER_ID_RAW_TERMINAL, TAILER_ID_REPLAY_INDEX_HINT,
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

fn write_segment_with_data() -> (tempfile::TempDir, std::path::PathBuf, u64, u32) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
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
            payload: b"abc".to_vec(),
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

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&sealed.bytes).expect("write block");
    file.sync_all().expect("sync");

    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    (
        tmp,
        prepared.path,
        committed_end,
        sealed.footer.block_crc32c,
    )
}

fn apply_marker(path: &std::path::Path, marker: CommitMarker) -> dcq::Result<()> {
    record_writeback_completed_end(path, marker.committed_end_bytes)
        .expect("writeback completed-end cursor");
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_barrier(
        path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
}

fn required_entries(committed_end: u64) -> [CheckpointEntry; 2] {
    [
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
    ]
}

#[test]
fn barrier_lane_checkpoint_state_snapshot_written_expected() {
    let (_tmp, path, committed_end, last_crc) = write_segment_with_data();
    let publisher =
        register_tailer_checkpoint_state(&path, TAILER_ID_PUBLISHER).expect("register publisher");
    let raw =
        register_tailer_checkpoint_state(&path, TAILER_ID_RAW_TERMINAL).expect("register raw");
    publisher
        .publish(
            4,
            10,
            committed_end,
            &encode_publisher_checkpoint_payload(2, 10),
        )
        .expect("publish publisher");
    raw.publish(
        4,
        10,
        committed_end,
        &encode_raw_terminal_checkpoint_payload(10),
    )
    .expect("publish raw");

    let marker = CommitMarker {
        committed_group_id: 3,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: last_crc,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    apply_marker(&path, marker.clone()).expect("barrier");

    let slots = read_commit_marker_slots(&path).expect("marker slots");
    let committed = if marker.slot_index() == 0 {
        slots.slot0
    } else {
        slots.slot1
    };
    let entries = decode_checkpoint_snapshot(&committed.checkpoint_snapshot).expect("decode");
    assert_eq!(entries.len(), 2);
    assert!(entries
        .iter()
        .any(|entry| entry.tailer_id == TAILER_ID_PUBLISHER));
    assert!(entries
        .iter()
        .any(|entry| entry.tailer_id == TAILER_ID_RAW_TERMINAL));
}

#[test]
fn barrier_snapshot_without_registered_runtime_state_uses_marker_snapshot_expected() {
    let (_tmp, path, committed_end, last_crc) = write_segment_with_data();
    let snapshot =
        encode_checkpoint_snapshot(&required_entries(committed_end)).expect("checkpoint snapshot");
    apply_marker(
        &path,
        CommitMarker {
            committed_group_id: 1,
            committed_end_bytes: committed_end,
            committed_candidate_seq: 2,
            committed_replay_seq_next: 0,
            last_unit_crc32c: last_crc,
            checkpoint_entry_bytes: 320,
            checkpoint_entry_count: 2,
            checkpoint_snapshot: snapshot,
        },
    )
    .expect("barrier should accept explicit marker checkpoint snapshot");

    let slots = read_commit_marker_slots(&path).expect("marker slots");
    let committed = if slots.slot0.committed_group_id == 1 {
        slots.slot0
    } else {
        slots.slot1
    };
    let entries = decode_checkpoint_snapshot(&committed.checkpoint_snapshot).expect("decode");
    assert_eq!(entries.len(), 2);
    assert!(entries
        .iter()
        .any(|entry| entry.tailer_id == TAILER_ID_PUBLISHER));
    assert!(entries
        .iter()
        .any(|entry| entry.tailer_id == TAILER_ID_RAW_TERMINAL));
}

#[test]
fn required_tailer_ids_missing_hard_stop() {
    let (_tmp, path, committed_end, last_crc) = write_segment_with_data();
    let snapshot = encode_checkpoint_snapshot(&[CheckpointEntry {
        tailer_id: TAILER_ID_PUBLISHER,
        flags: 0,
        epoch: 1,
        seq: 1,
        end_bytes_at_emit: committed_end,
        payload: encode_publisher_checkpoint_payload(1, 2).to_vec(),
    }])
    .expect("snapshot");
    let err = apply_marker(
        &path,
        CommitMarker {
            committed_group_id: 1,
            committed_end_bytes: committed_end,
            committed_candidate_seq: 2,
            committed_replay_seq_next: 0,
            last_unit_crc32c: last_crc,
            checkpoint_entry_bytes: 320,
            checkpoint_entry_count: 1,
            checkpoint_snapshot: snapshot,
        },
    )
    .expect_err("missing required checkpoint snapshot entry must hard-stop at barrier");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn required_tailer_payload_schema_invalid_hard_stop() {
    let (_tmp, path, committed_end, last_crc) = write_segment_with_data();
    let snapshot = encode_checkpoint_snapshot(&[
        CheckpointEntry {
            tailer_id: TAILER_ID_PUBLISHER,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: vec![0u8; 4],
        },
        CheckpointEntry {
            tailer_id: TAILER_ID_RAW_TERMINAL,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: encode_raw_terminal_checkpoint_payload(2).to_vec(),
        },
    ])
    .expect("snapshot");
    let err = apply_marker(
        &path,
        CommitMarker {
            committed_group_id: 1,
            committed_end_bytes: committed_end,
            committed_candidate_seq: 2,
            committed_replay_seq_next: 0,
            last_unit_crc32c: last_crc,
            checkpoint_entry_bytes: 320,
            checkpoint_entry_count: 2,
            checkpoint_snapshot: snapshot,
        },
    )
    .expect_err("invalid required payload schema must hard-stop at barrier");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn optional_replay_index_hint_crc_invalid_rejected_on_barrier() {
    let (_tmp, path, committed_end, last_crc) = write_segment_with_data();
    let mut entries = required_entries(committed_end).to_vec();
    entries.push(CheckpointEntry {
        tailer_id: TAILER_ID_REPLAY_INDEX_HINT,
        flags: 0,
        epoch: 1,
        seq: 1,
        end_bytes_at_emit: committed_end,
        payload: vec![0u8; 40],
    });
    let mut snapshot = encode_checkpoint_snapshot(&entries).expect("snapshot");
    // Corrupt replay-index-hint payload CRC (entry #2 offset + 36 bytes).
    let replay_index_crc_offset = 2 * 320 + 36;
    snapshot[replay_index_crc_offset] ^= 0xFF;

    let err = apply_marker(
        &path,
        CommitMarker {
            committed_group_id: 1,
            committed_end_bytes: committed_end,
            committed_candidate_seq: 2,
            committed_replay_seq_next: 0,
            last_unit_crc32c: last_crc,
            checkpoint_entry_bytes: 320,
            checkpoint_entry_count: 3,
            checkpoint_snapshot: snapshot,
        },
    )
    .expect_err("invalid checkpoint CRC must be rejected during barrier publication");
    assert!(!err.to_string().is_empty());
}

#[test]
fn unsupported_tailer_id_in_snapshot_hard_stop() {
    let (_tmp, path, committed_end, last_crc) = write_segment_with_data();
    let mut entries = required_entries(committed_end).to_vec();
    entries.push(CheckpointEntry {
        tailer_id: 99,
        flags: 0,
        epoch: 1,
        seq: 1,
        end_bytes_at_emit: committed_end,
        payload: vec![0u8; 8],
    });
    let snapshot = encode_checkpoint_snapshot(&entries).expect("snapshot");

    let err = apply_marker(
        &path,
        CommitMarker {
            committed_group_id: 1,
            committed_end_bytes: committed_end,
            committed_candidate_seq: 2,
            committed_replay_seq_next: 0,
            last_unit_crc32c: last_crc,
            checkpoint_entry_bytes: 320,
            checkpoint_entry_count: 3,
            checkpoint_snapshot: snapshot,
        },
    )
    .expect_err("unsupported tailer_id must hard-stop at barrier");
    assert!(matches!(err, DcqError::HardStop(_)));
}
