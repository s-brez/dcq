use super::*;

#[test]
fn recover_segment_required_checkpoint_end_bounds_hard_stop_expected() {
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
    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: sealed.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let slot_index = marker.slot_index();
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_syscall_barrier_with_writeback(&prepared.path, marker, &progress, "barrier");

    let slots = read_commit_marker_slots(&prepared.path).expect("marker slots");
    let published_marker = if slot_index == 0 {
        slots.slot0
    } else {
        slots.slot1
    };
    let mut entries =
        decode_checkpoint_snapshot(&published_marker.checkpoint_snapshot).expect("snapshot");
    let publisher = entries
        .iter_mut()
        .find(|entry| entry.tailer_id == TAILER_ID_PUBLISHER)
        .expect("publisher entry");
    publisher.end_bytes_at_emit = committed_end + 1;
    let mut mutated_marker = published_marker.clone();
    mutated_marker.checkpoint_snapshot = encode_checkpoint_snapshot(&entries).expect("snapshot");
    overwrite_marker_slot(&prepared.path, &mutated_marker);

    let err = recover_segment(&prepared.path)
        .expect_err("required checkpoint end_bytes bound must hard-stop in recovery");
    assert!(matches!(err, dcq::DcqError::HardStop(_)));
    assert!(err
        .to_string()
        .contains("required checkpoint end_bytes_at_emit exceeds committed_end_bytes"));
}

#[test]
fn recover_segment_required_checkpoint_window_enforced_expected() {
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

    let block1 = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: valid_normalized_dbn_payload(1_003),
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
    .expect("block1");
    let block2 = seal_homogeneous_block(
        2,
        2,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: valid_normalized_dbn_payload(1_004),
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
    .expect("block2");

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&block1.bytes).expect("write one");
    file.write_all(&block2.bytes).expect("write two");
    file.sync_all().expect("sync");

    let committed_end = DATA_START as u64 + block1.bytes.len() as u64 + block2.bytes.len() as u64;
    let marker = CommitMarker {
        committed_group_id: 2,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 3,
        committed_replay_seq_next: 0,
        last_unit_crc32c: block2.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_syscall_barrier_with_writeback(&prepared.path, marker, &progress, "barrier");

    let strict = RecoveryScanConfig {
        replay_recovery_scan_bytes_max: 64,
        replay_index_checkpoint_required: true,
        scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
        ..RecoveryScanConfig::default()
    };
    let err = recover_segment_with_config(&prepared.path, strict)
        .expect_err("required checkpoint window overflow must hard-stop");
    assert!(matches!(err, dcq::DcqError::HardStop(_)));

    let permissive = RecoveryScanConfig {
        replay_recovery_scan_bytes_max: 1_000_000,
        replay_index_checkpoint_required: false,
        scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
        ..RecoveryScanConfig::default()
    };
    let recovered = recover_segment_with_config(&prepared.path, permissive)
        .expect("non-required checkpoint may scan from data start");
    assert_eq!(recovered.committed_end_bytes, committed_end);
}

#[test]
fn recover_segment_required_checkpoint_without_checkpoint_scans_data_start_within_window_expected()
{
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

    let block = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: valid_normalized_dbn_payload(1_003),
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
    file.write_all(&block.bytes).expect("write block");
    file.sync_all().expect("sync");

    let committed_end = DATA_START as u64 + block.bytes.len() as u64;
    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: block.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_syscall_barrier_with_writeback(&prepared.path, marker, &progress, "barrier");

    let strict = RecoveryScanConfig {
        replay_recovery_scan_bytes_max: 1_000_000,
        replay_index_checkpoint_required: true,
        scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
        ..RecoveryScanConfig::default()
    };
    let recovered = recover_segment_with_config(&prepared.path, strict).expect(
        "required checkpoint mode may bounded-scan from DATA_START before first checkpoint",
    );
    assert_eq!(recovered.committed_end_bytes, committed_end);
    assert_eq!(recovered.committed_candidate_seq, 2);
    assert_eq!(recovered.candidate_disposition_seq_next, 0);
    assert_eq!(recovered.committed_replay_seq_next, 0);
}
