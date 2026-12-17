use dcq::{compute_prepared_segments_min_floor, PreparedPoolConfig, PreparedSegmentPool};

#[test]
fn roll_ahead_pool() {
    let floor = compute_prepared_segments_min_floor(100_000_000, 1.2, 200_000, 16 * 1024 * 1024)
        .expect("floor");
    assert!(floor >= 2);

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
    assert!(pool.prepared_segments_min_floor() >= 2);

    let target = pool.update_dynamic_target(7);
    assert_eq!(target, 7);

    let timeout_count = pool.record_roll_wait_timeout();
    assert_eq!(timeout_count, 1);
}
