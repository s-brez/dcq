use dcq::{storage::StoragePolicy, validate_retention_feasibility, RetentionFeasibilityInput};
static POLICY: StoragePolicy = StoragePolicy {
    profile_id: "test",
    profile_sha256: "",
    profile_relative: "",
    active_release: "",
    service: "",
    receipt_dir: "",
    receipt_schema: "",
    probe_id: "",
    calibration_relative: "",
    calibration_digest: || None,
    measurement: |_, _, _| Err("no measurement"),
    retention_floor_seconds: || 10800,
};
#[test]
fn configured_retention_feasibility_accepts_three_hour_floor_expected() {
    dcq::storage::install(&POLICY).unwrap();
    validate_retention_feasibility(
        10_800,
        &[RetentionFeasibilityInput {
            expected_peak_ingest_bytes_per_sec: 1,
            retention_target_s: 10_800,
            retention_safety_factor: 1.0,
        }],
    )
    .expect("configured 3h retention floor should be feasible");
    assert!(validate_retention_feasibility(
        10_800,
        &[RetentionFeasibilityInput {
            expected_peak_ingest_bytes_per_sec: 1,
            retention_target_s: 10_799,
            retention_safety_factor: 1.0,
        }],
    )
    .is_err());
}
