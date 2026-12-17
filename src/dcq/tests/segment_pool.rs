use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, compute_prepared_segments_min_floor,
    compute_roll_guard_bytes_effective, prepare_new_segment, DcqIdentity, DcqKind,
    PreparedPoolConfig, PreparedSegmentPool, RollGuardInput, SegmentRollAction, SegmentRollInput,
};

#[test]
fn roll_guard_formula_clamps_and_enforces_bounds_expected() {
    let v = compute_roll_guard_bytes_effective(RollGuardInput {
        ingress_rate_bytes_per_us_p99: 10.0,
        segment_prepare_p99_us: 1_000,
        roll_guard_safety_factor: 1.5,
        roll_guard_bytes_min: 1_000,
        roll_guard_bytes_max: 100_000,
        max_uncommitted_bytes_max: 20_000,
        commit_max_bytes: 4_000,
    })
    .expect("compute");
    // raw = 15000 -> max(required=28000) = 28000
    assert_eq!(v, 28_000);
}

#[test]
fn roll_guard_rejects_invalid_safety_factor_expected() {
    let err = compute_roll_guard_bytes_effective(RollGuardInput {
        ingress_rate_bytes_per_us_p99: 1.0,
        segment_prepare_p99_us: 1,
        roll_guard_safety_factor: 0.9,
        roll_guard_bytes_min: 1,
        roll_guard_bytes_max: 2,
        max_uncommitted_bytes_max: 1,
        commit_max_bytes: 0,
    })
    .expect_err("must fail");
    assert!(err.to_string().contains("safety_factor"));
}

#[test]
fn prepared_segments_floor_is_at_least_two_expected() {
    let floor = compute_prepared_segments_min_floor(0, 1.0, 1000, 1024 * 1024).expect("floor");
    assert_eq!(floor, 2);
}

#[test]
fn prepared_segments_floor_scales_with_risk_expected() {
    let floor = compute_prepared_segments_min_floor(100_000_000, 1.2, 200_000, 16 * 1024 * 1024)
        .expect("floor");
    assert!(floor >= 3);
}

#[test]
fn prepared_pool_roll_guard_hard_stop_expected() {
    let config = PreparedPoolConfig {
        prepared_segments_min: 2,
        prepared_segments_max: 8,
        prepared_segments_dynamic_enabled: true,
        certified: false,
        expected_peak_ingest_bytes_per_sec: 100_000_000,
        roll_guard_safety_factor: 1.2,
        segment_prepare_p99_us: 200_000,
        segment_capacity_bytes: 16 * 1024 * 1024,
    };
    let mut pool = PreparedSegmentPool::new(config).expect("pool");
    pool.mark_ingest_started();
    let err = pool
        .enforce_roll_guard(32 * 1024 * 1024, 64 * 1024 * 1024)
        .expect_err("must hard stop");
    assert!(err.to_string().contains("hard-stop"));
}

#[test]
fn prepared_pool_publish_take_and_target_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare");

    let config = PreparedPoolConfig {
        prepared_segments_min: 2,
        prepared_segments_max: 8,
        prepared_segments_dynamic_enabled: true,
        certified: false,
        expected_peak_ingest_bytes_per_sec: 10_000_000,
        roll_guard_safety_factor: 1.2,
        segment_prepare_p99_us: 50_000,
        segment_capacity_bytes: 2 * 1024 * 1024,
    };
    let mut pool = PreparedSegmentPool::new(config).expect("pool");
    pool.publish_prepared(prepared).expect("publish");
    assert_eq!(pool.prepared_segments_available(), 1);
    let target = pool.update_dynamic_target(5);
    assert_eq!(target, 5);
    let taken = pool.take_for_activation().expect("take");
    assert!(taken.path.exists());
    assert_eq!(pool.prepared_segments_available(), 0);
}

#[test]
fn decide_roll_action_roll_time_open_group_seals_then_roll_expected() {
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
            sealed_end_bytes: 1_048_576,
            committed_end_bytes: 1_048_576,
        })
        .expect("decision");
    assert_eq!(action, SegmentRollAction::SealAndBarrierThenRoll);
}

#[test]
fn decide_roll_action_roll_guard_visible_ahead_seals_then_roll_expected() {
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
            commit_group_open: false,
            open_segment_remaining_bytes: 512 * 1024,
            roll_guard_bytes_effective: 128 * 1024,
            sealed_end_bytes: 1_048_608,
            committed_end_bytes: 1_048_576,
        })
        .expect("decision");
    assert_eq!(action, SegmentRollAction::SealAndBarrierThenRoll);
}

#[test]
fn decide_roll_action_roll_now_when_ready_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        7,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare");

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
    let mut pool = PreparedSegmentPool::new(config).expect("pool");
    pool.publish_prepared(prepared).expect("publish");
    let action = pool
        .decide_roll_action(SegmentRollInput {
            roll_time_elapsed: true,
            commit_group_open: false,
            open_segment_remaining_bytes: 512 * 1024,
            roll_guard_bytes_effective: 128 * 1024,
            sealed_end_bytes: 1_048_576,
            committed_end_bytes: 1_048_576,
        })
        .expect("decision");
    assert_eq!(action, SegmentRollAction::RollBeforeAdmit);
}

#[test]
fn decide_roll_action_hard_stops_on_starvation_expected() {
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
    let err = pool
        .decide_roll_action(SegmentRollInput {
            roll_time_elapsed: true,
            commit_group_open: false,
            open_segment_remaining_bytes: 512 * 1024,
            roll_guard_bytes_effective: 128 * 1024,
            sealed_end_bytes: 1_048_576,
            committed_end_bytes: 1_048_576,
        })
        .expect_err("must hard-stop without prepared segment");
    assert!(err.to_string().contains("PAUSED_ROLL_STARVATION"));
}
