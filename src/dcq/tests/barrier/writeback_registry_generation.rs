use super::*;

#[test]
fn writeback_registry_generation_scoped_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        12,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    record_writeback_completed_end(&prepared.path, 32_768)
        .expect("record generation 0 completed-end cursor");

    let recycled = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 12,
        segment_gen: 1,
        segment_state: SegmentState::Prepared,
        created_ns: 124,
        capacity_bytes: 2 * 1024 * 1024,
        committed_end_bytes: dcq::DATA_START as u64,
        identity: identity(),
    })
    .expect("recycled header");
    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(0)).expect("seek");
    file.write_all(&recycled.to_bytes()).expect("write header");
    file.sync_all().expect("sync");

    let marker = CommitMarker {
        committed_group_id: 9,
        committed_end_bytes: 32_768,
        committed_candidate_seq: 0,
        committed_replay_seq_next: 0,
        last_unit_crc32c: 0,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, dcq::DATA_START as u64);
    let err = apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect_err("generation change must require a fresh writeback completed-end cursor");
    assert!(matches!(err, DcqError::HardStop(_)));
}
