use dcq::{
    append_replay_candidate_index_entry, compute_prune_eligible_segments, compute_recycle_decision,
    quarantine_pruning_enabled_v1, read_replay_candidate_index, rebuild_replay_candidate_index,
    resolve_prune_eligibility_source, validate_replay_candidate_index_required,
    PruneEligibilitySource, RecycleDecision, ReplayCandidateIndexEntry,
};

#[test]
fn replay_candidate_index_roundtrip_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("replay_candidate_index.v1.log");
    append_replay_candidate_index_entry(
        &path,
        ReplayCandidateIndexEntry {
            entry_version: 1,
            file_id: 1,
            segment_gen: 0,
            segment_id: 1,
            candidate_seq_start: 0,
            candidate_seq_end: 100,
            replay_seq_end: 100,
            sealed_end_bytes: 8192,
            created_ns: 1,
            finalized_ns: 2,
            flags: 1,
        },
    )
    .expect("append1");
    append_replay_candidate_index_entry(
        &path,
        ReplayCandidateIndexEntry {
            entry_version: 1,
            file_id: 2,
            segment_gen: 0,
            segment_id: 2,
            candidate_seq_start: 100,
            candidate_seq_end: 200,
            replay_seq_end: 200,
            sealed_end_bytes: 16384,
            created_ns: 3,
            finalized_ns: 4,
            flags: 1,
        },
    )
    .expect("append2");
    let rebuilt = rebuild_replay_candidate_index(&path).expect("rebuild");
    assert_eq!(rebuilt.get(&1).map(|entry| entry.replay_seq_end), Some(100));
    assert_eq!(rebuilt.get(&2).map(|entry| entry.replay_seq_end), Some(200));
}

#[test]
fn read_only_replay_candidate_index_rejects_partial_tail_without_repair() {
    use std::io::Write;

    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("replay_candidate_index.v1.log");
    append_replay_candidate_index_entry(
        &path,
        ReplayCandidateIndexEntry {
            entry_version: 1,
            file_id: 1,
            segment_gen: 0,
            segment_id: 1,
            candidate_seq_start: 0,
            candidate_seq_end: 100,
            replay_seq_end: 100,
            sealed_end_bytes: 8192,
            created_ns: 1,
            finalized_ns: 2,
            flags: 1,
        },
    )
    .expect("append");
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("open index")
        .write_all(&[1, 2, 3])
        .expect("append partial tail");
    let before = std::fs::read(&path).expect("read before");

    let error = read_replay_candidate_index(&path).expect_err("partial tail must reject");
    assert!(error.to_string().contains("partial or malformed tail"));
    assert_eq!(std::fs::read(&path).expect("read after"), before);
}

#[test]
fn prune_eligibility_from_acceptance_cursor_expected() {
    let mut index = std::collections::HashMap::new();
    index.insert(
        1,
        ReplayCandidateIndexEntry {
            entry_version: 1,
            file_id: 1,
            segment_gen: 0,
            segment_id: 1,
            candidate_seq_start: 0,
            candidate_seq_end: 100,
            replay_seq_end: 100,
            sealed_end_bytes: 8192,
            created_ns: 1,
            finalized_ns: 2,
            flags: 1,
        },
    );
    index.insert(
        2,
        ReplayCandidateIndexEntry {
            entry_version: 1,
            file_id: 2,
            segment_gen: 0,
            segment_id: 2,
            candidate_seq_start: 100,
            candidate_seq_end: 200,
            replay_seq_end: 200,
            sealed_end_bytes: 16384,
            created_ns: 3,
            finalized_ns: 4,
            flags: 1,
        },
    );
    let eligible = compute_prune_eligible_segments(&index, 150);
    assert_eq!(eligible, vec![1]);
}

#[test]
fn replay_index_required_for_dcq_enabled_expected() {
    assert!(validate_replay_candidate_index_required(true, false).is_err());
    validate_replay_candidate_index_required(false, false).expect("besteffort");
    validate_replay_candidate_index_required(true, true).expect("dcq");
    assert!(!quarantine_pruning_enabled_v1());
}

#[test]
fn prune_eligibility_source_resolution_expected() {
    assert_eq!(
        resolve_prune_eligibility_source(true, true).expect("dcq index"),
        PruneEligibilitySource::ReplayCandidateIndex
    );
    assert!(resolve_prune_eligibility_source(true, false).is_err());
    assert_eq!(
        resolve_prune_eligibility_source(false, true).expect("besteffort with index"),
        PruneEligibilitySource::ReplayCandidateIndex
    );
    assert_eq!(
        resolve_prune_eligibility_source(false, false).expect("scan-only fallback"),
        PruneEligibilitySource::ScanOnlyBestEffort
    );
}

#[test]
fn recycle_decision_segment_gen_overflow_expected() {
    assert_eq!(
        compute_recycle_decision(10, 1, 20).expect("reuse"),
        RecycleDecision::ReuseFile {
            next_segment_gen: 2
        }
    );
    assert_eq!(
        compute_recycle_decision(10, u16::MAX, 11).expect("allocate"),
        RecycleDecision::AllocateNewFile { next_file_id: 11 }
    );
    assert!(compute_recycle_decision(10, u16::MAX, 10).is_err());
}
