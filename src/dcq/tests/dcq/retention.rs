use dcq::{
    compute_retention_headroom, DiskBudgetConfig, ReplayCandidateIndexEntry, ReserveFileGovernor,
    RetentionHeadroomInput,
};
use tempfile::tempdir;

#[test]
fn retention_stalls_without_ack() {
    let mut index = std::collections::HashMap::new();
    index.insert(
        10u64,
        ReplayCandidateIndexEntry {
            entry_version: 1,
            file_id: 10,
            segment_gen: 0,
            segment_id: 10,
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
        11u64,
        ReplayCandidateIndexEntry {
            entry_version: 1,
            file_id: 11,
            segment_gen: 0,
            segment_id: 11,
            candidate_seq_start: 100,
            candidate_seq_end: 200,
            replay_seq_end: 200,
            sealed_end_bytes: 16384,
            created_ns: 3,
            finalized_ns: 4,
            flags: 1,
        },
    );

    // No downstream acceptance cursor advancement => no prune eligibility.
    let eligible = dcq::compute_prune_eligible_segments(&index, 0);
    assert!(eligible.is_empty());
}

#[test]
fn retention_feasibility_fail_closed() {
    let input = RetentionHeadroomInput {
        disk_free_bytes: 1_000,
        disk_budget_critical_free_bytes: 100,
        reserve_file_bytes_if_still_held: 200,
        expected_peak_ingest_bytes_per_sec: 100,
        retention_target_s: 10,
        retention_safety_factor: 1.2,
    };
    let headroom = compute_retention_headroom(input).expect("headroom");
    assert_eq!(headroom.retention_required_bytes, 1_200);
    assert_eq!(headroom.retention_usable_bytes, 700);
    assert_eq!(headroom.retention_headroom_bytes, 0);
    assert_eq!(headroom.retention_headroom_seconds, 0);
}

#[test]
fn reserve_file_governor_thresholds_expected() {
    let temp = tempdir().expect("tempdir");
    let mut governor = ReserveFileGovernor::new(temp.path(), 1024);
    let cfg = DiskBudgetConfig {
        disk_budget_reserve_free_bytes: 10_000,
        disk_budget_critical_free_bytes: 2_000,
    };

    let healthy = governor.evaluate(50_000, cfg).expect("healthy");
    assert!(healthy.reserve_held);
    assert!(!healthy.hard_stop_required);

    let low = governor.evaluate(1_500, cfg).expect("critical");
    assert!(!low.reserve_held);
    assert!(low.hard_stop_required);
}
