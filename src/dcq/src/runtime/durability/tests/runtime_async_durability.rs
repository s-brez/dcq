use super::*;

#[test]
fn runtime_async_durability_cursors_backlog_expected() {
    let cursors = test_async_cursors(128, 120, 100, 96);
    let backlog = cursors.backlog().expect("valid cursors");

    assert_eq!(backlog.staged_minus_durable_records, 8);
    assert_eq!(backlog.staged_minus_proven_records, 28);
    assert_eq!(backlog.durable_minus_proven_records, 20);
    assert_eq!(backlog.proven_minus_acked_records, 4);
    assert_eq!(backlog.capture_backlog_records(), 8);
    assert_eq!(backlog.max_records(), 20);
}

#[test]
fn runtime_async_durability_rejects_non_monotonic_cursors_expected() {
    let error = test_async_cursors(10, 11, 10, 10)
        .backlog()
        .expect_err("durable must not exceed staged");

    assert!(matches!(error, DcqError::HardStop(_)));
}

#[test]
fn runtime_async_durability_policy_classifies_thresholds_expected() {
    let policy = test_async_policy();
    let healthy =
        test_async_durability_decision(policy, test_async_cursors(100, 95, 95, 95), Some(10));
    assert_eq!(healthy.health, RuntimeAsyncDurabilityHealthState::Healthy);
    assert!(!healthy.capture_protection_required);
    assert!(!healthy.isolate_scope_hard_stop_required);

    let critical =
        test_async_durability_decision(policy, test_async_cursors(100, 80, 80, 80), Some(10));
    assert_eq!(critical.health, RuntimeAsyncDurabilityHealthState::Critical);
    assert!(critical.capture_protection_required);
    assert!(!critical.isolate_scope_hard_stop_required);

    let unsafe_decision =
        test_async_durability_decision(policy, test_async_cursors(100, 80, 80, 80), Some(1));
    assert_eq!(
        unsafe_decision.health,
        RuntimeAsyncDurabilityHealthState::Unsafe
    );
    assert!(unsafe_decision.capture_protection_required);
    assert!(unsafe_decision.isolate_scope_hard_stop_required);
}

#[test]
fn runtime_async_durability_unsafe_backlog_fails_closed_even_with_headroom_expected() {
    let decision = test_async_durability_decision(
        test_async_policy(),
        test_async_cursors(100, 70, 70, 70),
        Some(64),
    );

    assert_eq!(decision.health, RuntimeAsyncDurabilityHealthState::Unsafe);
    assert!(decision.capture_protection_required);
    assert!(decision.isolate_scope_hard_stop_required);
}

#[test]
fn runtime_async_durability_durable_to_proven_critical_backlog_protects_capture_expected() {
    let decision = test_async_durability_decision(
        test_async_policy(),
        test_async_cursors(40, 40, 15, 15),
        Some(10_000),
    );

    assert_eq!(decision.health, RuntimeAsyncDurabilityHealthState::Critical);
    assert!(decision.capture_protection_required);
    assert!(!decision.isolate_scope_hard_stop_required);
}

#[test]
fn runtime_async_durability_durable_to_proven_unsafe_backlog_fails_closed_expected() {
    let decision = test_async_durability_decision(
        test_async_policy(),
        test_async_cursors(70_000, 70_000, 0, 0),
        Some(10_000),
    );

    assert_eq!(decision.health, RuntimeAsyncDurabilityHealthState::Unsafe);
    assert!(decision.capture_protection_required);
    assert!(decision.isolate_scope_hard_stop_required);
}

#[test]
fn runtime_async_durability_proven_to_acked_critical_backlog_protects_capture_expected() {
    let decision = test_async_durability_decision(
        test_async_policy(),
        test_async_cursors(40, 40, 40, 15),
        Some(10_000),
    );

    assert_eq!(decision.health, RuntimeAsyncDurabilityHealthState::Critical);
    assert!(decision.capture_protection_required);
    assert!(!decision.isolate_scope_hard_stop_required);
}

#[test]
fn runtime_async_durability_proven_to_acked_unsafe_backlog_fails_closed_expected() {
    let decision = test_async_durability_decision(
        test_async_policy(),
        test_async_cursors(70_000, 70_000, 70_000, 0),
        Some(10_000),
    );

    assert_eq!(decision.health, RuntimeAsyncDurabilityHealthState::Unsafe);
    assert!(decision.capture_protection_required);
    assert!(decision.isolate_scope_hard_stop_required);
}

#[test]
fn runtime_async_durability_split_backlog_does_not_double_count_gates_expected() {
    let decision = test_async_durability_decision(
        test_async_policy(),
        test_async_cursors(30, 15, 0, 0),
        Some(10_000),
    );

    assert_eq!(decision.backlog.staged_minus_proven_records, 30);
    assert_eq!(decision.backlog.max_records(), 15);
    assert_eq!(decision.health, RuntimeAsyncDurabilityHealthState::Degraded);
    assert!(!decision.capture_protection_required);
    assert!(!decision.isolate_scope_hard_stop_required);
}

#[test]
fn runtime_async_durability_volatile_bytes_protects_capture_expected() {
    let decision = evaluate_runtime_async_durability(RuntimeAsyncDurabilityInput {
        cursors: test_async_cursors(100, 100, 100, 100),
        volatile_residence: RuntimeAsyncDurabilityVolatileResidence {
            records: 0,
            bytes: test_async_policy().critical_volatile_residence_bytes,
            oldest_age_ns: 0,
        },
        fq_overwrite_headroom_records: Some(10_000),
        policy: test_async_policy(),
    })
    .expect("async durability volatile-byte decision");

    assert_eq!(decision.health, RuntimeAsyncDurabilityHealthState::Critical);
    assert!(decision.capture_protection_required);
    assert!(!decision.isolate_scope_hard_stop_required);
}

#[test]
fn runtime_async_durability_volatile_age_fails_closed_expected() {
    let decision = evaluate_runtime_async_durability(RuntimeAsyncDurabilityInput {
        cursors: test_async_cursors(100, 100, 100, 100),
        volatile_residence: RuntimeAsyncDurabilityVolatileResidence {
            records: 0,
            bytes: 0,
            oldest_age_ns: test_async_policy().unsafe_volatile_residence_age_ns,
        },
        fq_overwrite_headroom_records: Some(10_000),
        policy: test_async_policy(),
    })
    .expect("async durability volatile-age decision");

    assert_eq!(decision.health, RuntimeAsyncDurabilityHealthState::Unsafe);
    assert!(decision.capture_protection_required);
    assert!(decision.isolate_scope_hard_stop_required);
}
