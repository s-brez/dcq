use dcq::{
    compute_retention_headroom, DiskBudgetConfig, ReserveFileGovernor, RetentionHeadroomInput,
};

#[test]
fn retention_headroom_formula_expected() {
    let out = compute_retention_headroom(RetentionHeadroomInput {
        disk_free_bytes: 10_000,
        disk_budget_critical_free_bytes: 1_000,
        reserve_file_bytes_if_still_held: 2_000,
        expected_peak_ingest_bytes_per_sec: 100,
        retention_target_s: 50,
        retention_safety_factor: 1.2,
    })
    .expect("compute");
    // required = 6000, usable = 7000, headroom = 1000
    assert_eq!(out.retention_required_bytes, 6_000);
    assert_eq!(out.retention_usable_bytes, 7_000);
    assert_eq!(out.retention_headroom_bytes, 1_000);
    assert_eq!(out.retention_headroom_seconds, 10);
}

#[test]
fn reserve_file_governor_thresholds_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let reserve_bytes = 1024 * 1024;
    let mut governor = ReserveFileGovernor::new(tmp.path(), reserve_bytes);
    let config = DiskBudgetConfig {
        disk_budget_reserve_free_bytes: 1000,
        disk_budget_critical_free_bytes: 100,
    };

    let status_ok = governor.evaluate(5000, config).expect("evaluate high");
    assert!(status_ok.reserve_held);
    assert!(!status_ok.hard_stop_required);
    assert!(governor.reserve_path().exists());
    let metadata = governor
        .reserve_path()
        .metadata()
        .expect("reserve metadata");
    assert_eq!(metadata.len(), reserve_bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        assert!(
            metadata.blocks().saturating_mul(512) >= reserve_bytes,
            "reserve must consume physical blocks rather than be sparse"
        );
    }

    let status_low = governor.evaluate(500, config).expect("evaluate low");
    assert!(!status_low.reserve_held);
    assert!(!governor.reserve_path().exists());
    assert!(!status_low.hard_stop_required);

    let status_boundary = governor
        .evaluate(1100, config)
        .expect("evaluate hysteresis boundary");
    assert!(
        !status_boundary.reserve_held,
        "reserve must not be recreated at reserve+critical boundary"
    );

    let status_recreate = governor
        .evaluate(1101, config)
        .expect("evaluate above hysteresis boundary");
    assert!(status_recreate.reserve_held);
    assert!(governor.reserve_path().exists());

    let mut restarted = ReserveFileGovernor::new(tmp.path(), reserve_bytes);
    let status_after_restart = restarted
        .evaluate(500, config)
        .expect("release prior reserve after restart");
    assert!(!status_after_restart.reserve_held);
    assert!(!restarted.reserve_path().exists());

    let status_critical = governor.evaluate(100, config).expect("critical");
    assert!(status_critical.hard_stop_required);
}
