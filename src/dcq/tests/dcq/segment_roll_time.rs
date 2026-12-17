use dcq::{PreparedPoolConfig, PreparedSegmentPool, SegmentRollAction, SegmentRollInput};

#[test]
fn roll_time_enforced() {
    let config = PreparedPoolConfig {
        prepared_segments_min: 2,
        prepared_segments_max: 8,
        prepared_segments_dynamic_enabled: false,
        certified: false,
        expected_peak_ingest_bytes_per_sec: 10_000_000,
        roll_guard_safety_factor: 1.1,
        segment_prepare_p99_us: 25_000,
        segment_capacity_bytes: 2 * 1024 * 1024,
    };
    let pool = PreparedSegmentPool::new(config).expect("pool");

    let action = pool
        .decide_roll_action(SegmentRollInput {
            roll_time_elapsed: true,
            commit_group_open: true,
            open_segment_remaining_bytes: 512 * 1024,
            roll_guard_bytes_effective: 128 * 1024,
            sealed_end_bytes: 900_000,
            committed_end_bytes: 900_000,
        })
        .expect("decision");
    assert_eq!(action, SegmentRollAction::SealAndBarrierThenRoll);

    let err = pool
        .decide_roll_action(SegmentRollInput {
            roll_time_elapsed: true,
            commit_group_open: false,
            open_segment_remaining_bytes: 512 * 1024,
            roll_guard_bytes_effective: 128 * 1024,
            sealed_end_bytes: 900_000,
            committed_end_bytes: 900_000,
        })
        .expect_err("roll required with zero prepared segments must hard-stop");
    assert!(err.to_string().contains("PAUSED_ROLL_STARVATION"));
}
