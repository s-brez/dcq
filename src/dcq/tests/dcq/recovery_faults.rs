use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, apply_barrier,
    encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, prepare_new_segment, record_writeback_completed_end,
    recover_segment, register_tailer_checkpoint_state, seal_homogeneous_block, AppendLimits,
    AppendRecord, BarrierBackend, BarrierOperation, CheckpointEntry, CommitMarker, CommitProgress,
    DcqError, DcqIdentity, DcqKind, RecordKind, DATA_START, TAILER_ID_PUBLISHER,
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
fn sigbus_hard_stop() {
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

    let committed_block = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: b"committed".to_vec(),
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
    file.write_all(&committed_block.bytes)
        .expect("write committed block");
    file.sync_all().expect("sync");

    let committed_end = DATA_START as u64 + committed_block.bytes.len() as u64;
    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: committed_block.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: required_checkpoint_snapshot(committed_end, 2),
    };
    let progress = CommitProgress::new(0, DATA_START as u64);
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes).expect("writeback");
    publish_required_checkpoint_states(&prepared.path, &marker);
    apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect("barrier");

    // Deterministic committed-byte read-fault proxy for SIGBUS/EIO behavior.
    let truncate_file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open for truncate");
    truncate_file
        .set_len(committed_end.saturating_sub(1))
        .expect("truncate");
    truncate_file.sync_all().expect("sync truncate");

    let err = recover_segment(&prepared.path).expect_err("committed read fault must hard-stop");
    match err {
        DcqError::HardStop(message) => {
            assert_eq!(
                message,
                "committed-byte read fault treated as CORRUPT_COMMITTED"
            );
        }
        other => panic!("expected hard-stop, got {other:?}"),
    }
}
