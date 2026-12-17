use super::*;

#[test]
fn recover_segment_payload_sized_scan_cap_rejects_valid_committed_block_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        1,
        64 * 1024,
        identity(),
    )
    .expect("prepare");

    let large_record_count = 44u32;
    let mut large_payload = Vec::new();
    for index in 0..large_record_count {
        large_payload.extend_from_slice(&valid_normalized_dbn_payload(1_000 + u64::from(index)));
    }
    let payload_cap = large_payload.len();
    let append_limits = AppendLimits {
        max_record_bytes: payload_cap as u32,
        max_raw_record_bytes: payload_cap as u32,
        records_bytes_max: 4096,
        block_bytes_total_max: 4096,
        require_single_pass_crc32c: true,
        page_size: 0,
    };
    let large_block = seal_homogeneous_block(
        1,
        0,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: large_payload,
            metadata: Some(AppendRecordMetadata {
                record_count: large_record_count,
                ..Default::default()
            }),
        }],
        append_limits,
    )
    .expect("large block");
    let marker_block = seal_homogeneous_block(
        2,
        u64::from(large_record_count),
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: valid_normalized_dbn_payload(1_002),
            metadata: Some(Default::default()),
        }],
        append_limits,
    )
    .expect("marker block");
    let payload_sized_scan_cap = payload_cap as u64;
    assert!(
        large_block.bytes.len() as u64 > payload_sized_scan_cap,
        "test must write a valid block larger than the payload-sized scan cap"
    );
    assert!(
        marker_block.bytes.len() as u64 <= payload_sized_scan_cap,
        "marker-referenced block must validate so committed scan reaches the large block"
    );

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&large_block.bytes).expect("write large");
    file.write_all(&marker_block.bytes).expect("write marker");
    file.sync_all().expect("sync");

    let committed_end =
        DATA_START as u64 + large_block.bytes.len() as u64 + marker_block.bytes.len() as u64;
    let marker = CommitMarker {
        committed_group_id: 2,
        committed_end_bytes: committed_end,
        committed_candidate_seq: u64::from(large_record_count) + 1,
        committed_replay_seq_next: 0,
        last_unit_crc32c: marker_block.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_syscall_barrier_with_writeback(&prepared.path, marker, &progress, "barrier");

    let undersized = RecoveryScanConfig {
        block_bytes_total_max: payload_sized_scan_cap,
        ..permissive_recovery_config()
    };
    let err = recover_segment_with_config(&prepared.path, undersized)
        .expect_err("payload-sized scan cap must reject the committed block envelope");
    assert!(
        err.to_string()
            .contains("invalid block inside committed region"),
        "unexpected recovery error: {err}"
    );

    let writer_sized = RecoveryScanConfig {
        block_bytes_total_max: large_block.bytes.len() as u64,
        ..permissive_recovery_config()
    };
    let recovered = recover_segment_with_config(&prepared.path, writer_sized).expect("recover");
    assert_eq!(recovered.committed_end_bytes, committed_end);
}
