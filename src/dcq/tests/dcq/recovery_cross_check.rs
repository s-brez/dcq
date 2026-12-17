use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, apply_barrier,
    encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, prepare_new_segment, record_writeback_completed_end,
    recover_segment, recover_segment_with_config, register_tailer_checkpoint_state,
    seal_homogeneous_block, AppendLimits, AppendRecord, AppendRecordMetadata, BarrierBackend,
    BarrierOperation, CheckpointEntry, CommitMarker, CommitProgress, DcqIdentity, DcqKind,
    RecordKind, RecoveryScanConfig, RecoveryScanIoBackend, DATA_START, TAILER_ID_PUBLISHER,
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

fn test_dbn_record(instrument_id: u32, ts_event_ns: u64) -> Vec<u8> {
    let mut record = vec![0u8; 48];
    record[0] = 12;
    record[1] = 0;
    record[2..4].copy_from_slice(&1u16.to_le_bytes());
    record[4..8].copy_from_slice(&instrument_id.to_le_bytes());
    record[8..16].copy_from_slice(&ts_event_ns.to_le_bytes());
    record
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
fn checkpoint_seq_mismatch() {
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

    let data_block = seal_homogeneous_block(
        1,
        0,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: test_dbn_record(1, 1),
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
    .expect("data block");

    let mut admit_payload = vec![0u8; 32];
    admit_payload[0..8].copy_from_slice(&0u64.to_le_bytes());
    admit_payload[8..12].copy_from_slice(&1u32.to_le_bytes());
    admit_payload[12..16].copy_from_slice(&0u32.to_le_bytes());
    admit_payload[16..24].copy_from_slice(&0u64.to_le_bytes());
    admit_payload[24..32].copy_from_slice(&0u64.to_le_bytes());
    let admit_block = seal_homogeneous_block(
        2,
        0,
        &[AppendRecord {
            kind: RecordKind::ReplayAdmitRange,
            payload: admit_payload,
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
    .expect("admit block");

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&data_block.bytes).expect("write data");
    file.write_all(&admit_block.bytes).expect("write admit");
    file.sync_all().expect("sync");

    let committed_end =
        DATA_START as u64 + data_block.bytes.len() as u64 + admit_block.bytes.len() as u64;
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
        committed_group_id: 2,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 1,
        committed_replay_seq_next: 2,
        last_unit_crc32c: admit_block.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: snapshot,
    };
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes).expect("writeback");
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

    let err = recover_segment(&prepared.path).expect_err("replay mismatch must hard-stop");
    assert!(matches!(err, dcq::DcqError::HardStop(_)));
}

#[test]
fn recovery_uses_logical_normalized_dbn_record_count_expected() {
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

    let data_block = seal_homogeneous_block(
        1,
        0,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: {
                let mut payload = test_dbn_record(1, 1);
                payload.extend_from_slice(&test_dbn_record(2, 2));
                payload
            },
            metadata: Some(AppendRecordMetadata {
                record_count: 2,
                ..AppendRecordMetadata::default()
            }),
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
    .expect("data block");

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&data_block.bytes).expect("write data");
    file.sync_all().expect("sync");

    let committed_end = DATA_START as u64 + data_block.bytes.len() as u64;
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
    ])
    .expect("snapshot");
    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: data_block.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: snapshot,
    };
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes).expect("writeback");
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

    let recovered = recover_segment_with_config(
        &prepared.path,
        RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
            ..RecoveryScanConfig::default()
        },
    )
    .expect("recover");
    assert_eq!(recovered.committed_candidate_seq, 2);
}
