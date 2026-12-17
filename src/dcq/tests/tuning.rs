use std::collections::BTreeMap;

use serde_json::json;

use dcq::{
    clamp_durability_max_delay_us, compare_candidates, compute_tuning_plan_digest,
    validate_required_probe_set, validate_tuning_lock, TuningLock, TuningPlan,
};

#[test]
fn tuning_plan_digest_deterministic_expected() {
    let mut candidates = BTreeMap::new();
    candidates.insert("a".to_string(), vec![json!(1), json!(2)]);
    let plan = TuningPlan {
        plan_id: "p1".to_string(),
        candidates,
    };
    let d1 = compute_tuning_plan_digest(&plan).expect("digest1");
    let d2 = compute_tuning_plan_digest(&plan).expect("digest2");
    assert_eq!(d1, d2);
}

#[test]
fn tuning_lock_validation_expected() {
    let lock = TuningLock {
        plan_id: "p1".to_string(),
        tuning_plan_digest: "abc".to_string(),
        locked_values: BTreeMap::new(),
    };
    validate_tuning_lock(&lock, "abc", true).expect("valid");
    assert!(validate_tuning_lock(&lock, "def", true).is_err());
    assert!(validate_tuning_lock(&lock, "abc", false).is_err());
}

#[test]
fn durability_delay_clamp_and_probe_set_expected() {
    assert_eq!(
        clamp_durability_max_delay_us(1000, 500, 800).expect("clamp"),
        800
    );
    assert!(clamp_durability_max_delay_us(1000, 0, 800).is_err());

    let probes = vec![
        "barrier_microbench".to_string(),
        "metadata_prep_probe".to_string(),
        "copy_crc_throughput".to_string(),
        "scheduler_gap".to_string(),
        "waitpkg_effectiveness".to_string(),
        "wake_to_run".to_string(),
        "futex_wait_wake_l_sys".to_string(),
        "l_fsync_latency_distribution".to_string(),
        "b_disk_seq_throughput".to_string(),
    ];
    validate_required_probe_set(&probes).expect("probes");
    assert!(validate_required_probe_set(&probes[..8]).is_err());
}

#[test]
fn tuning_candidate_tiebreak_order_expected() {
    let a = (100, 50, 10, json!(1), "a".to_string());
    let b = (100, 50, 10, json!(2), "b".to_string());
    assert!(compare_candidates(a.clone(), b.clone()).is_lt());
    assert!(compare_candidates(b, a).is_gt());
}
