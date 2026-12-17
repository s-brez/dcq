use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, apply_barrier,
    encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, prepare_new_segment, read_segment_header,
    record_writeback_completed_end, recover_segment, register_tailer_checkpoint_state,
    seal_homogeneous_block, AppendLimits, AppendRecord, BarrierBackend, BarrierOperation,
    CheckpointEntry, CommitMarker, CommitProgress, DcqError, DcqIdentity, DcqKind, RecordKind,
    SegmentState, DATA_START, TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL,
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
fn corrupt_committed_hard_stop() {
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
    let older_marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: committed_block.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: required_checkpoint_snapshot(committed_end, 2),
    };
    let newer_marker = CommitMarker {
        committed_group_id: 2,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: committed_block.footer.block_crc32c ^ 0xffff_ffff,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: required_checkpoint_snapshot(committed_end, 2),
    };
    let progress = CommitProgress::new(0, DATA_START as u64);

    record_writeback_completed_end(&prepared.path, older_marker.committed_end_bytes)
        .expect("writeback older");
    publish_required_checkpoint_states(&prepared.path, &older_marker);
    apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker: older_marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect("barrier older");

    record_writeback_completed_end(&prepared.path, newer_marker.committed_end_bytes)
        .expect("writeback newer");
    publish_required_checkpoint_states(&prepared.path, &newer_marker);
    apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker: newer_marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect("barrier newer");

    let err = recover_segment(&prepared.path)
        .expect_err("valid marker referenced CRC mismatch must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let header = read_segment_header(&prepared.path).expect("read header after hard-stop");
    assert_eq!(
        header.segment_state,
        SegmentState::CorruptChecksum,
        "committed corruption must persist CORRUPT_CHECKSUM segment state before hard-stop"
    );
}
