use super::*;

fn write_single_rollover_block(
    partition_dir: &std::path::Path,
    file_id: u64,
    group_id: u64,
    record_seq_start: u64,
    record: AppendRecord,
    committed_candidate_seq: u64,
    committed_replay_seq_next: u64,
) -> dcq::PreparedSegment {
    let prepared = prepare_new_segment(
        partition_dir,
        DcqKind::Candidate,
        file_id,
        0,
        group_id,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare rollover segment");
    let block = seal_homogeneous_block(
        group_id,
        record_seq_start,
        &[record],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 8192,
            block_bytes_total_max: 65536,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("seal rollover block");
    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open rollover segment");
    file.seek(SeekFrom::Start(DATA_START as u64))
        .expect("seek rollover data");
    file.write_all(&block.bytes).expect("write rollover block");
    file.sync_all().expect("sync rollover block");
    let committed_end_bytes = DATA_START as u64 + block.bytes.len() as u64;
    let marker = CommitMarker {
        committed_group_id: group_id,
        committed_end_bytes,
        committed_candidate_seq,
        committed_replay_seq_next,
        last_unit_crc32c: block.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    apply_syscall_barrier_with_writeback(
        &prepared.path,
        marker,
        &CommitProgress::new(0, DATA_START as u64),
        "rollover barrier",
    );
    prepared
}

#[test]
fn recover_candidate_rollover_uses_partition_cursor_floor_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = write_single_rollover_block(
        tmp.path(),
        1,
        11,
        100,
        AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: valid_normalized_dbn_payload(1_000),
            metadata: Some(Default::default()),
        },
        101,
        90,
    );

    let error = inspect_segment_read_only_with_config(&prepared.path, permissive_recovery_config())
        .expect_err("segment-local replay zero must not validate a carried partition cursor");
    assert!(format!("{error}").contains("committed_replay_seq_next mismatch"));

    let recovered = inspect_segment_read_only_with_config_and_cursor_floor(
        &prepared.path,
        permissive_recovery_config(),
        RecoveryCursorFloor {
            committed_candidate_seq: 100,
            candidate_disposition_seq_next: 90,
            committed_replay_seq_next: 90,
        },
    )
    .expect("recover rollover segment from partition floor");
    assert_eq!(recovered.committed_candidate_seq, 101);
    assert_eq!(recovered.candidate_disposition_seq_next, 90);
    assert_eq!(recovered.committed_replay_seq_next, 90);
    assert_eq!(
        recovered.audit_trace.replay_seed_source,
        RecoveryReplaySeed::PartitionFloor
    );
}

#[test]
fn recover_replay_only_rollover_uses_partition_cursor_floor_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut admit_payload = vec![0u8; 32];
    admit_payload[0..8].copy_from_slice(&100u64.to_le_bytes());
    admit_payload[8..12].copy_from_slice(&1u32.to_le_bytes());
    admit_payload[16..24].copy_from_slice(&90u64.to_le_bytes());
    let prepared = write_single_rollover_block(
        tmp.path(),
        1,
        12,
        0,
        AppendRecord {
            kind: RecordKind::ReplayAdmitRange,
            payload: admit_payload,
            metadata: Some(Default::default()),
        },
        101,
        91,
    );

    let recovered = inspect_segment_read_only_with_config_and_cursor_floor(
        &prepared.path,
        permissive_recovery_config(),
        RecoveryCursorFloor {
            committed_candidate_seq: 101,
            candidate_disposition_seq_next: 100,
            committed_replay_seq_next: 90,
        },
    )
    .expect("recover replay-only rollover from partition floor");
    assert_eq!(recovered.committed_candidate_seq, 101);
    assert_eq!(recovered.candidate_disposition_seq_next, 101);
    assert_eq!(recovered.committed_replay_seq_next, 91);
}

#[test]
fn recover_segment_replay_admit_range_beyond_committed_data_hard_stop_expected() {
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

    let data_block = seal_homogeneous_block(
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
    .expect("data block");
    let mut admit_payload = vec![0u8; 32];
    admit_payload[0..8].copy_from_slice(&0u64.to_le_bytes()); // candidate_seq_start
    admit_payload[8..12].copy_from_slice(&2u32.to_le_bytes()); // record_count (beyond committed NORMALIZED_DBN extent)
    admit_payload[12..16].copy_from_slice(&0u32.to_le_bytes()); // flags
    admit_payload[16..24].copy_from_slice(&0u64.to_le_bytes()); // replay_seq_start
    admit_payload[24..32].copy_from_slice(&0u64.to_le_bytes()); // reserved0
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

    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    f.write_all(&data_block.bytes).expect("write data block");
    f.write_all(&admit_block.bytes).expect("write admit block");
    f.sync_all().expect("sync");

    let committed_end =
        DATA_START as u64 + data_block.bytes.len() as u64 + admit_block.bytes.len() as u64;
    let marker = CommitMarker {
        committed_group_id: 2,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 1,
        committed_replay_seq_next: 0,
        last_unit_crc32c: admit_block.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_syscall_barrier_with_writeback(&prepared.path, marker, &progress, "barrier");

    let err = recover_segment(&prepared.path).expect_err("invalid admit range must hard-stop");
    assert!(matches!(err, dcq::DcqError::HardStop(_)));
}

#[test]
fn recover_segment_replay_exclude_range_beyond_committed_data_hard_stop_expected() {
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

    let data_block = seal_homogeneous_block(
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
    .expect("data block");
    let mut drop_payload = vec![0u8; 32];
    drop_payload[0..8].copy_from_slice(&0u64.to_le_bytes()); // candidate_seq_start
    drop_payload[8..12].copy_from_slice(&2u32.to_le_bytes()); // record_count (beyond committed NORMALIZED_DBN extent)
    drop_payload[12..16].copy_from_slice(&1u32.to_le_bytes()); // reason_code
    drop_payload[16..24].copy_from_slice(&0u64.to_le_bytes()); // reserved0
    drop_payload[24..32].copy_from_slice(&0u64.to_le_bytes()); // reserved1
    let drop_block = seal_homogeneous_block(
        2,
        0,
        &[AppendRecord {
            kind: RecordKind::ReplayExcludeRange,
            payload: drop_payload,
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
    .expect("exclude block");

    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    f.write_all(&data_block.bytes).expect("write data block");
    f.write_all(&drop_block.bytes).expect("write exclude block");
    f.sync_all().expect("sync");

    let committed_end =
        DATA_START as u64 + data_block.bytes.len() as u64 + drop_block.bytes.len() as u64;
    let marker = CommitMarker {
        committed_group_id: 2,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 1,
        committed_replay_seq_next: 0,
        last_unit_crc32c: drop_block.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_syscall_barrier_with_writeback(&prepared.path, marker, &progress, "barrier");

    let err =
        recover_segment(&prepared.path).expect_err("invalid replay-exclude range must hard-stop");
    assert!(matches!(err, dcq::DcqError::HardStop(_)));
}

#[test]
fn recover_partition_replay_only_successor_rejects_false_terminal_expected() {
    // Two records isolate a carried cursor from a CRC-valid but false marker terminal.
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = identity();
    let partition_dir = tmp
        .path()
        .join(&identity.node_id)
        .join(DcqKind::Candidate.as_str())
        .join(&identity.subject)
        .join(&identity.payload_lineage_id)
        .join(&identity.normalization_profile_id);
    let predecessor = write_single_rollover_block(
        &partition_dir,
        1,
        1,
        0,
        AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: valid_normalized_dbn_payload(1_000),
            metadata: Some(Default::default()),
        },
        1,
        0,
    );
    let mut payload = vec![0u8; 32];
    payload[8..12].copy_from_slice(&1u32.to_le_bytes());
    let successor = write_single_rollover_block(
        &partition_dir,
        2,
        2,
        0,
        AppendRecord {
            kind: RecordKind::ReplayAdmitRange,
            payload,
            metadata: None,
        },
        2,
        1,
    );
    let error = dcq::recover_partition(&partition_dir, permissive_recovery_config())
        .expect_err("false marker terminal must remain corruption");
    assert!(
        error
            .to_string()
            .contains("committed_candidate_seq mismatch"),
        "{error}"
    );
    assert_eq!(
        read_segment_header(&successor.path)
            .expect("successor header")
            .segment_state,
        SegmentState::CorruptChecksum
    );
    assert_ne!(
        read_segment_header(&predecessor.path)
            .expect("predecessor header")
            .segment_state,
        SegmentState::CorruptChecksum
    );
}

#[test]
fn recover_partition_candidate_preserves_profile_required_tailer_expected() {
    // One committed record suffices to exercise the profile-checkpoint admission boundary.
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = identity();
    let partition_dir = tmp
        .path()
        .join(&identity.node_id)
        .join(DcqKind::Candidate.as_str())
        .join(&identity.subject)
        .join(&identity.payload_lineage_id)
        .join(&identity.normalization_profile_id);
    write_single_rollover_block(
        &partition_dir,
        1,
        1,
        0,
        AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: valid_normalized_dbn_payload(1_000),
            metadata: Some(Default::default()),
        },
        1,
        0,
    );
    assert_eq!(
        dcq::recover_partition(&partition_dir, permissive_recovery_config())
            .expect("ordinary checkpoint requirements")
            .len(),
        1
    );
    let error = dcq::recover_partition_with_required_tailer_ids(
        &partition_dir,
        permissive_recovery_config(),
        &[42],
    )
    .expect_err("profile checkpoint requirement must reach candidate recovery");
    assert!(matches!(error, dcq::DcqError::HardStop(_)), "{error}");
    assert!(error.to_string().contains("checkpoint"), "{error}");
}
