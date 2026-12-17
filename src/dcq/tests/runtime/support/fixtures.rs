use super::*;

pub(crate) fn valid_normalized_dbn_payload(ts_event_ns: u64) -> Vec<u8> {
    let len = 48usize;
    let mut record = vec![0u8; len];
    record[0] = (len / 4) as u8;
    record[1] = 0x00;
    record[2..4].copy_from_slice(&7u16.to_le_bytes());
    record[4..8].copy_from_slice(&42u32.to_le_bytes());
    record[8..16].copy_from_slice(&ts_event_ns.to_le_bytes());
    record
}

pub(crate) fn prepare_partition_with_invalid_replay_index_hint(root: &Path) -> PathBuf {
    let identity = sample_identity();
    let partition_dir = root
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity.clone(),
    )
    .expect("prepare segment");
    let sealed = seal_homogeneous_block(
        1,
        0,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: valid_normalized_dbn_payload(1_000),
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
    .expect("seal block");
    let mut segment_file = std::fs::OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open segment");
    use std::io::{Seek, SeekFrom, Write};
    segment_file
        .seek(SeekFrom::Start(DATA_START as u64))
        .expect("seek data start");
    segment_file
        .write_all(&sealed.bytes)
        .expect("write sealed block");
    segment_file.sync_all().expect("sync segment");

    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    let mut invalid_hint_payload = vec![0u8; 40];
    invalid_hint_payload[0..8].copy_from_slice(&committed_end.to_le_bytes());
    invalid_hint_payload[8..16].copy_from_slice(&0u64.to_le_bytes());
    invalid_hint_payload[16..24].copy_from_slice(&0u64.to_le_bytes());
    invalid_hint_payload[24..32].copy_from_slice(&1u64.to_le_bytes());
    invalid_hint_payload[32..36].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

    let checkpoint_entries = vec![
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
        CheckpointEntry {
            tailer_id: TAILER_ID_REPLAY_INDEX_HINT,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: invalid_hint_payload,
        },
    ];
    let checkpoint_snapshot =
        encode_checkpoint_snapshot(&checkpoint_entries).expect("encode checkpoint snapshot");
    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 1,
        committed_replay_seq_next: 0,
        last_unit_crc32c: sealed.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: checkpoint_entries.len() as u32,
        checkpoint_snapshot,
    };
    record_writeback_completed_end(&prepared.path, committed_end).expect("record writeback end");
    apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &CommitProgress::new(0, DATA_START as u64),
    )
    .expect("apply barrier");

    partition_dir
}

pub(crate) fn prepare_partition_with_publication_cache_hint_conflict(root: &Path) -> PathBuf {
    let identity = sample_identity();
    let partition_dir = root
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity.clone(),
    )
    .expect("prepare segment");
    let committed_block = seal_homogeneous_block(
        1,
        0,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: valid_normalized_dbn_payload(1_001),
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
    .expect("seal committed block");
    let tail_block = seal_homogeneous_block(
        2,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: valid_normalized_dbn_payload(1_002),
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
    .expect("seal tail block");
    let mut segment_file = std::fs::OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open segment");
    use std::io::{Seek, SeekFrom, Write};
    segment_file
        .seek(SeekFrom::Start(DATA_START as u64))
        .expect("seek data start");
    segment_file
        .write_all(&committed_block.bytes)
        .expect("write committed block");
    segment_file
        .write_all(&tail_block.bytes)
        .expect("write tail block");
    segment_file.sync_all().expect("sync segment");

    let committed_end = DATA_START as u64 + committed_block.bytes.len() as u64;
    let checkpoint_entries = vec![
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
    ];
    let checkpoint_snapshot =
        encode_checkpoint_snapshot(&checkpoint_entries).expect("encode checkpoint snapshot");
    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 1,
        committed_replay_seq_next: 0,
        last_unit_crc32c: committed_block.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: checkpoint_entries.len() as u32,
        checkpoint_snapshot,
    };
    record_writeback_completed_end(&prepared.path, committed_end).expect("record writeback end");
    apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &CommitProgress::new(0, DATA_START as u64),
    )
    .expect("apply barrier");

    partition_dir
}

// One candidate and one replay-only successor isolate cursor carry across restart.
// More market records would not add coverage at this boundary.
pub(crate) fn prepare_partition_with_replay_only_successor(root: &Path) -> PathBuf {
    let identity = sample_identity();
    let partition_dir = root
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 8192,
        block_bytes_total_max: 65536,
        require_single_pass_crc32c: true,
        page_size: 0,
    };
    let first = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity.clone(),
    )
    .expect("first segment");
    let mut appender = RuntimeDurabilityAppender::new(
        &first.path,
        limits,
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("candidate appender");
    appender
        .commit_normalized_dbn_payload(&valid_normalized_dbn_payload(1_000))
        .expect("commit candidate before interruption");
    let committed = appender.state();
    drop(appender);
    let successor = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        2,
        0,
        2,
        2 * 1024 * 1024,
        identity,
    )
    .expect("successor segment");
    let state = RuntimeDurabilityState {
        next_group_id: committed.next_group_id,
        committed_candidate_seq: committed.committed_candidate_seq,
        candidate_disposition_seq_next: committed.candidate_disposition_seq_next,
        committed_replay_seq_next: committed.committed_replay_seq_next,
        raw_disposition_seq_next: committed.raw_disposition_seq_next,
        ..RuntimeDurabilityState::default()
    };
    let mut appender =
        RuntimeDurabilityAppender::new(&successor.path, limits, BarrierBackend::Syscall, state)
            .expect("successor appender");
    appender
        .commit_replay_admission_metadata(&[dcq::ReplayAdmissionMetadata::Admit(
            dcq::ReplayAdmitRange {
                candidate_seq_begin: 0,
                candidate_seq_end: 1,
            },
        )])
        .expect("commit replay-only successor");
    drop(appender);
    partition_dir
}
