use super::*;

#[test]
fn recover_sealed_segment_uses_footer_boundary_without_tail_gap_scan_expected() {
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
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_syscall_barrier_with_writeback(&prepared.path, marker, &progress, "barrier");

    let original_header = read_segment_header(&prepared.path).expect("read header");
    let sealed_header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: original_header.dcq_kind,
        file_id: original_header.file_id,
        segment_gen: original_header.segment_gen,
        segment_state: SegmentState::Sealed,
        created_ns: original_header.created_ns,
        capacity_bytes: original_header.capacity_bytes,
        committed_end_bytes: committed_end,
        identity: original_header.identity.clone(),
    })
    .expect("sealed header");
    let footer = SegmentFooter {
        segment_id: sealed_header.segment_id,
        record_count: 1,
        data_record_count: 1,
        bytes_committed: committed_end,
        candidate_seq_max: 1,
    }
    .to_bytes()
    .expect("footer bytes");
    f.seek(SeekFrom::Start(committed_end))
        .expect("seek segment footer");
    f.write_all(&footer).expect("write segment footer");
    f.seek(SeekFrom::Start(0)).expect("seek sealed header");
    f.write_all(&sealed_header.to_bytes())
        .expect("write sealed header");
    f.sync_all().expect("sync seal");

    let result =
        recover_segment_with_config(&prepared.path, permissive_recovery_config()).expect("recover");
    assert_eq!(result.committed_end_bytes, committed_end);
    assert_eq!(result.scan_validated_end, committed_end);
    assert!(result.corruption.is_none());
}
