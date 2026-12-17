use super::*;

#[test]
fn apply_barrier_requires_observed_writeback_coverage_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let marker = CommitMarker {
        committed_group_id: 7,
        committed_end_bytes: 24_576,
        committed_candidate_seq: 4,
        committed_replay_seq_next: 4,
        last_unit_crc32c: 5,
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
    .expect_err("must hard-stop when no writeback completed-end cursor observation exists");
    assert!(err.to_string().contains("hard-stop"));
}
