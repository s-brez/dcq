use super::*;

#[test]
fn runtime_drift_tick_ceiling_gap_class_disk_bound_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    std::fs::write(
        tmp.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "ratio_commit_rc99": 1.2,
            "p99_commit_latency_us_max": 100.0
        }))
        .expect("encode tuning report"),
    )
    .expect("write tuning report");
    let mut signals = normal_signals();
    signals.barrier_duration_p95_us = Some(90);
    signals.barrier_duration_p99_us = Some(95);
    let ceiling = run_certified_not_due_drift_tick_for_ceiling(
        tmp.path(),
        &control_loop_profile_defaults(),
        signals,
    );
    assert_eq!(
        ceiling
            .get("ceiling_gap_class")
            .and_then(Value::as_str)
            .expect("ceiling gap class"),
        "disk_bound"
    );
}

#[test]
fn runtime_drift_tick_ceiling_gap_class_cacheline_bound_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    std::fs::write(
        tmp.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "ratio_commit_rc99": 2.0,
            "l_cc_p99_ns": 120.0,
            "l_cc_p99_ns_baseline": 100.0
        }))
        .expect("encode tuning report"),
    )
    .expect("write tuning report");
    let ceiling = run_certified_not_due_drift_tick_for_ceiling(
        tmp.path(),
        &control_loop_profile_defaults(),
        normal_signals(),
    );
    assert_eq!(
        ceiling
            .get("ceiling_gap_class")
            .and_then(Value::as_str)
            .expect("ceiling gap class"),
        "cacheline_bound"
    );
}

#[test]
fn runtime_drift_tick_ceiling_gap_class_scheduler_bound_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    std::fs::write(
        tmp.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "ratio_commit_rc99": 2.0,
            "p99_commit_latency_us_max": 100.0
        }))
        .expect("encode tuning report"),
    )
    .expect("write tuning report");
    let mut signals = normal_signals();
    signals.cpu_throttle_ratio = Some(0.2);
    signals.barrier_duration_p95_us = Some(120);
    signals.barrier_duration_p99_us = Some(150);
    let ceiling = run_certified_not_due_drift_tick_for_ceiling(
        tmp.path(),
        &control_loop_profile_defaults(),
        signals,
    );
    assert_eq!(
        ceiling
            .get("ceiling_gap_class")
            .and_then(Value::as_str)
            .expect("ceiling gap class"),
        "scheduler_bound"
    );
}

#[test]
fn runtime_drift_tick_pagefault_minor_fault_breach_fail_closed_expected() {
    let tmp_shared = tempfile::tempdir().expect("tempdir shared");
    write_matching_tuning_digest_artifacts(tmp_shared.path(), None);
    std::fs::write(
        tmp_shared.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "ratio_commit_rc99": 2.0,
            "append_minor_faults_per_sec_max": 2.0,
            "append_minor_faults_delta": 3.0
        }))
        .expect("encode shared tuning report"),
    )
    .expect("write shared tuning report");
    let cert_paths_shared = [tmp_shared.path()];
    let observed_probe_ids_shared = required_probe_ids_for_test();
    let shared_err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths_shared,
        cert_profile: Some(&control_loop_profile_defaults()),
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: Some(observed_probe_ids_shared.as_slice()),
        cert_all_gates_passed: true,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: true,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("shared-vcpu pagefault breach must fail closed");
    assert!(matches!(shared_err, DcqError::FailClosed(_)));

    let tmp_bare = tempfile::tempdir().expect("tempdir bare");
    write_matching_tuning_digest_artifacts(tmp_bare.path(), None);
    std::fs::write(
        tmp_bare.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "ratio_commit_rc99": 2.0,
            "append_minor_faults_per_sec_max": 0.0,
            "append_minor_faults_delta": 1.0
        }))
        .expect("encode bare tuning report"),
    )
    .expect("write bare tuning report");
    let mut bare_profile = control_loop_profile_defaults();
    bare_profile.host_class = Some("bare_metal".to_string());
    let cert_paths_bare = [tmp_bare.path()];
    let observed_probe_ids_bare = required_probe_ids_for_test();
    let bare_err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths_bare,
        cert_profile: Some(&bare_profile),
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: Some(observed_probe_ids_bare.as_slice()),
        cert_all_gates_passed: true,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("bare-metal pagefault breach must fail closed");
    assert!(matches!(bare_err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_drift_tick_append_minor_fault_budget_breach_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    std::fs::write(
        tmp.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "append_minor_faults_per_sec_max": 2.0,
            "append_minor_faults_delta": 3.0
        }))
        .expect("encode tuning report"),
    )
    .expect("write tuning report");
    let cert_paths = [tmp.path()];
    let observed_probe_ids = required_probe_ids_for_test();

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&control_loop_profile_defaults()),
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: Some(observed_probe_ids.as_slice()),
        cert_all_gates_passed: true,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: true,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("append minor-fault budget breach must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_drift_tick_append_minor_fault_budget_within_limit_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    std::fs::write(
        tmp.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "append_minor_faults_per_sec_max": 2.0,
            "append_minor_faults_delta": 1.0
        }))
        .expect("encode tuning report"),
    )
    .expect("write tuning report");
    let cert_paths = [tmp.path()];
    let observed_probe_ids = required_probe_ids_for_test();

    let decision = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&control_loop_profile_defaults()),
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: Some(observed_probe_ids.as_slice()),
        cert_all_gates_passed: true,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: true,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect("within-budget faults must keep tick running");
    assert!(!decision.drift_recheck_due);
    assert!(decision.cert_evaluation.is_none());
}

#[test]
fn runtime_drift_tick_ceiling_gap_class_io_uring_misconfig_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_matching_tuning_digest_artifacts(
        tmp.path(),
        Some(json!({
            "barrier_backend": "io_uring"
        })),
    );
    std::fs::write(
        tmp.path().join("cert_state.json"),
        serde_json::to_vec(&json!({
            "cert_state": "non_certified",
            "reasons": ["NOT_CERTIFIED_IORING_REQUIRED_FLAG_MISSING"]
        }))
        .expect("encode cert state"),
    )
    .expect("write cert state");
    std::fs::write(
        tmp.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "ratio_commit_rc99": 2.0,
            "barrier_backend": "io_uring"
        }))
        .expect("encode tuning report"),
    )
    .expect("write tuning report");
    let ceiling = run_certified_not_due_drift_tick_for_ceiling(
        tmp.path(),
        &control_loop_profile_defaults(),
        normal_signals(),
    );
    assert_eq!(
        ceiling
            .get("ceiling_gap_class")
            .and_then(Value::as_str)
            .expect("ceiling gap class"),
        "io_uring_misconfig"
    );
}

#[test]
fn runtime_drift_tick_emits_io_uring_artifact_missing_reason_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_required_cert_artifacts(tmp.path(), None);
    let cert_paths = [tmp.path()];
    let mut profile = control_loop_profile_defaults();
    profile.defaults.insert(
        "barrier_backend".to_string(),
        Value::String("io_uring".to_string()),
    );

    let due = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: true,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 130,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect("tick due");
    let cert_evaluation = due.cert_evaluation.expect("cert drift recheck evaluation");

    assert!(cert_evaluation
        .reasons
        .iter()
        .any(|reason| reason == "NOT_CERTIFIED_ARTIFACT_MISSING_io_uring_taskwork_summary"));
}
