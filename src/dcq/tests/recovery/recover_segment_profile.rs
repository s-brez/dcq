use super::*;

#[test]
fn recover_segment_profile_required_tailer_missing_hard_stop_expected() {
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
        last_unit_crc32c: sealed.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: snapshot,
    };
    publish_required_checkpoint_states(&prepared.path, &marker);
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record writeback completion");
    apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &CommitProgress::new(0, DATA_START as u64),
    )
    .expect("barrier");

    let err = recover_segment_with_config_and_required_tailer_ids(
        &prepared.path,
        RecoveryScanConfig::default(),
        &[42],
    )
    .expect_err("missing profile-required checkpoint tailer must hard-stop");
    assert!(matches!(err, dcq::DcqError::HardStop(_)));
}

#[test]
fn recover_segment_profile_required_tailer_present_expected() {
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
            tailer_id: 42,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: committed_end,
            payload: b"profile".to_vec(),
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
    publish_required_checkpoint_states(&prepared.path, &marker);
    let profile = register_tailer_checkpoint_state_with_allowed_tailer_ids(
        &prepared.path,
        42,
        &[TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL, 42],
    )
    .expect("register profile tailer");
    profile
        .publish(1, 1, committed_end, b"profile")
        .expect("publish profile tailer");
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record writeback completion");
    apply_barrier_with_required_tailer_ids(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &CommitProgress::new(0, DATA_START as u64),
        &[42],
    )
    .expect("barrier");

    let recovered = recover_segment_with_config_and_required_tailer_ids(
        &prepared.path,
        permissive_recovery_config(),
        &[42],
    )
    .expect("recover");
    assert_eq!(recovered.committed_end_bytes, committed_end);
}
