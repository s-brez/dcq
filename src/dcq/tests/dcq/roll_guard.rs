use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, prepare_new_segment, DcqIdentity,
    DcqKind, PreparedPoolConfig, PreparedSegmentPool, SegmentRollAction, SegmentRollInput,
};

fn prepared_pool_with_segments() -> PreparedSegmentPool {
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
        11,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare");
    let prepared2 = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        12,
        0,
        2,
        2 * 1024 * 1024,
        DcqIdentity::new(
            "node-1",
            "md.EXAMPLE.market",
            alias_payload_lineage_id(b"map-v1"),
            alias_normalization_profile_id(b"norm-v1"),
        )
        .expect("identity"),
    )
    .expect("prepare2");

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
    pool.publish_prepared(prepared2).expect("publish2");
    pool
}

#[test]
fn no_cross_segment_commit() {
    let pool = prepared_pool_with_segments();

    let action = pool
        .decide_roll_action(SegmentRollInput {
            roll_time_elapsed: false,
            commit_group_open: true,
            open_segment_remaining_bytes: 64 * 1024,
            roll_guard_bytes_effective: 128 * 1024,
            sealed_end_bytes: 1_000_000,
            committed_end_bytes: 1_000_000,
        })
        .expect("decision");
    assert_eq!(action, SegmentRollAction::SealAndBarrierThenRoll);

    let action = pool
        .decide_roll_action(SegmentRollInput {
            roll_time_elapsed: false,
            commit_group_open: false,
            open_segment_remaining_bytes: 64 * 1024,
            roll_guard_bytes_effective: 128 * 1024,
            sealed_end_bytes: 1_000_000,
            committed_end_bytes: 1_000_000,
        })
        .expect("decision");
    assert_eq!(action, SegmentRollAction::RollBeforeAdmit);
}
