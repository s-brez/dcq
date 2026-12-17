use super::*;

#[test]
fn recover_segment_torn_newer_marker_slot_falls_back_to_older_expected() {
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
    let newer_valid = CommitMarker {
        committed_group_id: 2,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: sealed.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_syscall_barrier_with_writeback(&prepared.path, older_valid, &progress, "older barrier");
    apply_syscall_barrier_with_writeback(&prepared.path, newer_valid, &progress, "newer barrier");

    // Corrupt only the newer slot CRC field (slot 0 for group_id=2). Recovery
    // must ignore the torn newer slot and fall back to the older valid slot.
    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open for corrupt");
    file.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64 + 44))
        .expect("seek crc");
    file.write_all(&0xdead_beefu32.to_le_bytes())
        .expect("write crc");
    file.sync_all().expect("sync corrupt");

    let result =
        recover_segment_with_config(&prepared.path, permissive_recovery_config()).expect("recover");
    assert_eq!(result.committed_group_id, 1);
    assert_eq!(result.committed_end_bytes, committed_end);
}
