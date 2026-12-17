use super::*;

#[test]
fn runtime_drift_tick_wires_cadence_scheduler_and_cert_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];

    let not_due = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: None,
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: false,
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
    .expect("tick not due");
    assert_eq!(not_due.scheduler_mode, SchedulerMode::Normal);
    assert_eq!(not_due.maintenance_role, None);
    assert!(!not_due.drift_recheck_due);
    assert!(not_due.cert_evaluation.is_none());
    assert!(not_due.transport_epoch_action.is_none());
    assert_eq!(not_due.next_last_drift_check_seconds, 100);

    let due = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: None,
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: false,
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
    assert!(due.drift_recheck_due);
    assert_eq!(due.next_last_drift_check_seconds, 130);
    assert_eq!(due.scheduler_mode, SchedulerMode::Normal);
    assert_eq!(due.maintenance_role, None);
    assert!(due.cert_evaluation.is_some());
    assert!(due.transport_epoch_action.is_none());
    assert!(due.prune_decision.is_none());
}

#[test]
fn runtime_drift_tick_certified_recheck_cadence_miss_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let profile = control_loop_profile_defaults();
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    let observed_probe_ids = required_probe_ids_for_test();

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: Some(observed_probe_ids.as_slice()),
        cert_all_gates_passed: false,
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
        now_seconds: 131,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("certified runtime drift recheck cadence misses must fail closed");

    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("cadence miss"));
}

#[test]
fn runtime_drift_tick_certified_requires_attested_hot_path_evidence_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let observed_probe_ids = required_probe_ids_for_test();
    let profile = control_loop_profile_defaults();

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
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
    .expect_err("certified drift tick must require attested append hot-path evidence");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_drift_tick_certified_append_alloc_observation_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_append_hot_path_evidence(tmp.path(), &[], 1);
    let cert_paths = [tmp.path()];
    let observed_probe_ids = required_probe_ids_for_test();
    let profile = control_loop_profile_defaults();

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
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
    .expect_err(
        "certified drift tick must hard-stop when append hot path allocations are observed",
    );
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_drift_tick_certified_append_formatting_observation_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_append_hot_path_evidence_with_extended_options(
        tmp.path(),
        &[],
        0,
        AppendHotPathEvidenceOptions {
            observed_formatting_count: 1,
            ..AppendHotPathEvidenceOptions::default()
        },
    );
    let cert_paths = [tmp.path()];
    let observed_probe_ids = required_probe_ids_for_test();
    let profile = control_loop_profile_defaults();

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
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
    .expect_err(
        "certified drift tick must hard-stop when append hot path formatting/logging/tracing is observed",
    );
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_drift_tick_certified_append_atomic_rmw_observation_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_append_hot_path_evidence_with_extended_options(
        tmp.path(),
        &[],
        0,
        AppendHotPathEvidenceOptions {
            observed_atomic_rmw_count: 1,
            ..AppendHotPathEvidenceOptions::default()
        },
    );
    let cert_paths = [tmp.path()];
    let observed_probe_ids = required_probe_ids_for_test();
    let profile = control_loop_profile_defaults();

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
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
    .expect_err(
        "certified drift tick must hard-stop when append hot path shared atomic read-modify-write is observed",
    );
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_drift_tick_non_certified_append_observations_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_append_hot_path_evidence(tmp.path(), &["clock_gettime"], 1);
    let cert_paths = [tmp.path()];

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: None,
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: false,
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
    .expect_err("drift tick must hard-stop when append hot-path observations violate policy");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_drift_tick_non_certified_legacy_append_observations_enforced_without_artifact_expected()
{
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: None,
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: false,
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
        append_hot_path_observed_syscalls: &["clock_gettime"],
        append_hot_path_observed_alloc_count: 1,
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
    .expect_err("legacy caller-supplied drift observations must drive enforcement");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_drift_tick_non_certified_legacy_append_lock_observations_enforced_without_artifact_expected(
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: None,
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: false,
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
        append_hot_path_observed_lock_count: 1,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("legacy caller-supplied drift lock observations must drive enforcement");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert!(err
        .to_string()
        .contains("locks observed on append hot path after warmup"));
}

#[test]
fn runtime_drift_tick_non_certified_legacy_append_formatting_observations_enforced_without_artifact_expected(
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: None,
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: false,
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
        append_hot_path_observed_formatting_count: 1,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("legacy caller-supplied drift formatting observations must drive enforcement");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert!(err
        .to_string()
        .contains("formatting/logging/tracing observed on append hot path after warmup"));
}

#[test]
fn runtime_drift_tick_non_certified_legacy_append_atomic_rmw_observations_enforced_without_artifact_expected(
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: None,
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: false,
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
        append_hot_path_observed_atomic_rmw_count: 1,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("legacy caller-supplied drift atomic-rmw observations must drive enforcement");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert!(err
        .to_string()
        .contains("shared atomic read-modify-write observed on append hot path after warmup"));
}
