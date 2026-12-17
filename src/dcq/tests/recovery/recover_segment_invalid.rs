use super::*;

#[test]
fn recover_segment_invalid_newer_marker_referenced_crc_hard_stop_expected() {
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
    .expect("block");
    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    f.write_all(&sealed.bytes).expect("write block");
    f.sync_all().expect("sync");

    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    let older_valid = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: sealed.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let newer_invalid = CommitMarker {
        committed_group_id: 2,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: sealed.footer.block_crc32c ^ 0xffff_ffff,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_syscall_barrier_with_writeback(&prepared.path, older_valid, &progress, "older barrier");
    apply_syscall_barrier_with_writeback(&prepared.path, newer_invalid, &progress, "newer barrier");

    let read_only_err =
        inspect_segment_read_only_with_config(&prepared.path, permissive_recovery_config())
            .expect_err("read-only inspection must reject the corrupt marker");
    assert!(matches!(read_only_err, dcq::DcqError::HardStop(_)));
    assert_eq!(
        read_segment_header(&prepared.path)
            .expect("read unchanged header")
            .segment_state,
        SegmentState::Prepared
    );

    let err = recover_segment(&prepared.path)
        .expect_err("referenced CRC mismatch in a valid marker must hard-stop");
    assert!(matches!(err, dcq::DcqError::HardStop(_)));
    let header = read_segment_header(&prepared.path).expect("read header");
    assert_eq!(header.segment_state, SegmentState::CorruptChecksum);
}

#[test]
fn recover_segment_invalid_optional_replay_index_hint_ignored_expected() {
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
    .expect("block");
    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    f.write_all(&sealed.bytes).expect("write block");
    f.sync_all().expect("sync");

    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    let mut invalid_hint_payload = vec![0u8; 40];
    invalid_hint_payload[0..8].copy_from_slice(&committed_end.to_le_bytes());
    invalid_hint_payload[8..16].copy_from_slice(&0u64.to_le_bytes());
    invalid_hint_payload[16..24].copy_from_slice(&0u64.to_le_bytes());
    invalid_hint_payload[24..32].copy_from_slice(&1u64.to_le_bytes());
    invalid_hint_payload[32..36].copy_from_slice(&0xDEADBEEFu32.to_le_bytes()); // no matching checkpoint record CRC
    let checkpoint_snapshot = encode_checkpoint_snapshot(&[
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
            tailer_id: 3,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: invalid_hint_payload,
        },
    ])
    .expect("checkpoint snapshot");
    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: sealed.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 3,
        checkpoint_snapshot,
    };
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_syscall_barrier_with_writeback(&prepared.path, marker, &progress, "barrier");

    let recovered =
        recover_segment_with_config(&prepared.path, permissive_recovery_config()).expect("recover");
    assert_eq!(recovered.committed_end_bytes, committed_end);
}
