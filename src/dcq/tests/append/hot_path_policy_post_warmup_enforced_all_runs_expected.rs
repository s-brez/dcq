use super::*;

#[test]
fn hot_path_policy_post_warmup_enforced_all_runs_expected() {
    enforce_hot_path_policy(false, true, false, &[], HotPathObservationCounts::default())
        .expect("hot path clean");
    let err = enforce_hot_path_policy(
        false,
        true,
        false,
        &["clock_gettime"],
        HotPathObservationCounts::default(),
    )
    .expect_err("must hard stop");
    assert!(err.to_string().contains("hard-stop"));
    let err = enforce_hot_path_policy(
        true,
        true,
        false,
        &["futex"],
        HotPathObservationCounts::default(),
    )
    .expect_err("must hard stop");
    assert!(err.to_string().contains("hard-stop"));
    let err = enforce_hot_path_policy(
        false,
        true,
        false,
        &[],
        HotPathObservationCounts {
            observed_lock_count: 1,
            ..HotPathObservationCounts::default()
        },
    )
    .expect_err("must hard stop");
    assert!(err.to_string().contains("hard-stop"));
}
