use super::*;

#[test]
fn runtime_drift_tick_resolves_control_loop_outputs_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let profile = control_loop_profile_defaults();
    let tick = |cpu_throttle_ratio| {
        run_runtime_drift_tick(RuntimeDriftTickInput {
            certified_requested: false,
            cert_paths: &cert_paths,
            cert_profile: Some(&profile),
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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: SchedulerSignals {
                cpu_pressure_some_avg10: Some(0.7),
                cpu_pressure_full_avg10: Some(0.0),
                io_pressure_some_avg10: Some(0.8),
                io_pressure_full_avg10: Some(0.0),
                cpu_throttle_ratio,
                steal_ratio: Some(0.0),
                dirty_headroom_bytes: 4096,
                barrier_duration_p95_us: None,
                barrier_duration_p99_us: None,
                tailer_lag_records: None,

                scheduler_gap_us: None,

                wake_to_run_p99_us: None,
            },
            maintenance_requests: SchedulerMaintenanceRequests {
                disk_budget_emergency: false,
                scrubber_deadline: false,
                pruning_headroom: false,
                cache_eviction_behind_downstream_ack: false,
                manifest_maintenance: true,
            },
            append_hot_path_observed_syscalls: &[],
            append_hot_path_observed_alloc_count: 0,
            append_hot_path_observed_lock_count: 0,
            append_hot_path_observed_formatting_count: 0,
            append_hot_path_observed_atomic_rmw_count: 0,
            runtime_drift_recheck_seconds: 30,
            last_drift_check_seconds: 100,
            now_seconds: 101,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("drift tick")
    };

    // PSI is still available on a cgroup without a numeric CPU quota.
    let unlimited = tick(None).control_loop_trace_event;
    assert!(unlimited.input_cpu_signals_unavailable);
    assert!(unlimited.input_scheduler_signal_blind);
    assert_eq!(unlimited.input_cpu_throttle_ratio_bps, None);
    assert_eq!(unlimited.input_cpu_pressure_some_avg10_bps, Some(7_000));
    let decision = tick(Some(0.0));
    assert_eq!(decision.scheduler_mode, SchedulerMode::Degraded);
    assert_eq!(
        decision.control_loop_output.commit_max_delay_us_resolved,
        75
    );
    assert_eq!(
        decision.control_loop_output.commit_max_records_resolved,
        512
    );
    assert_eq!(
        decision.control_loop_output.max_uncommitted_bytes_resolved,
        2048
    );
    assert_eq!(
        decision
            .control_loop_output
            .durability_max_delay_us_resolved,
        50
    );
    assert_eq!(
        decision
            .control_loop_output
            .writeback_max_bytes_per_sec_effective,
        1_000_000
    );
    assert!(!decision.control_loop_output.oscillation_mode);
    assert!(!decision.control_loop_output.pause_admissions);
    assert_eq!(decision.control_loop_trace_event.ts_ns, 101 * 1_000_000_000);
    assert_eq!(
        decision
            .control_loop_trace_event
            .input_cpu_pressure_some_avg10_bps,
        Some(7_000)
    );
    assert_eq!(
        decision
            .control_loop_trace_event
            .input_cpu_throttle_ratio_bps,
        Some(0)
    );
    assert!(
        !decision
            .control_loop_trace_event
            .input_cpu_signals_unavailable
    );
    assert!(
        !decision
            .control_loop_trace_event
            .input_scheduler_signal_blind
    );
    assert_eq!(
        decision
            .control_loop_trace_event
            .output_commit_max_delay_us_resolved,
        75
    );
    assert_eq!(
        decision.control_loop_trace_event.selected_maintenance_role,
        None
    );
}

#[test]
fn runtime_drift_tick_resolves_control_loop_flush_floor_for_shared_vcpu_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    std::fs::write(
        tmp.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "flush_floor_p99_us": 124.2
        }))
        .expect("encode tuning report"),
    )
    .expect("write tuning report");
    let mut profile = control_loop_profile_defaults();
    profile
        .defaults
        .insert("commit_max_delay_us".to_string(), Value::from(200));
    let decision = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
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
        cert_shared_vcpu_profile: true,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: SchedulerSignals {
            barrier_duration_p99_us: Some(6_000),
            ..normal_signals()
        },
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 101,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect("drift tick");

    assert_eq!(
        decision.control_loop_output.commit_max_delay_us_resolved,
        125
    );
    assert_eq!(
        decision
            .control_loop_output
            .durability_max_delay_us_resolved,
        125
    );
    assert_eq!(
        decision.control_loop_output.commit_max_records_resolved,
        256
    );
}

#[test]
fn runtime_drift_tick_flush_floor_exceeds_configured_bounds_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    std::fs::write(
        tmp.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "flush_floor_p99_us": 250.0
        }))
        .expect("encode tuning report"),
    )
    .expect("write tuning report");
    let profile = control_loop_profile_defaults();
    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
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
        now_seconds: 101,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("flush floor above configured bounds must fail closed");

    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("flush_floor_p99_us"));
}

#[test]
fn runtime_drift_tick_ignores_flush_floor_for_non_shared_vcpu_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    std::fs::write(
        tmp.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "flush_floor_p99_us": 124.2
        }))
        .expect("encode tuning report"),
    )
    .expect("write tuning report");
    let profile = control_loop_profile_defaults();
    let decision = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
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
        now_seconds: 101,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect("drift tick");

    assert_eq!(decision.scheduler_mode, SchedulerMode::Normal);
    assert_eq!(
        decision.control_loop_output.commit_max_delay_us_resolved,
        75
    );
    assert_eq!(
        decision
            .control_loop_output
            .durability_max_delay_us_resolved,
        50
    );
}

#[test]
fn runtime_drift_tick_recovery_mode_resolves_smaller_batches_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let profile = control_loop_profile_defaults();
    let decision = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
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
        cert_shared_vcpu_profile: true,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: SchedulerSignals {
            cpu_pressure_some_avg10: Some(0.0),
            cpu_pressure_full_avg10: Some(0.0),
            io_pressure_some_avg10: Some(0.0),
            io_pressure_full_avg10: Some(0.0),
            cpu_throttle_ratio: Some(0.0),
            steal_ratio: Some(0.0),
            dirty_headroom_bytes: 4096,
            barrier_duration_p95_us: None,
            barrier_duration_p99_us: None,
            tailer_lag_records: Some(20_000),

            scheduler_gap_us: None,

            wake_to_run_p99_us: None,
        },
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 101,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect("drift tick");

    assert_eq!(decision.scheduler_mode, SchedulerMode::Recovery);
    assert_eq!(
        decision.control_loop_output.commit_max_delay_us_resolved,
        37
    );
    assert_eq!(
        decision.control_loop_output.commit_max_records_resolved,
        256
    );
    assert_eq!(
        decision.control_loop_output.max_uncommitted_bytes_resolved,
        1024
    );
    assert!(!decision.control_loop_output.pause_admissions);
}

#[test]
fn runtime_drift_tick_dirty_headroom_coupling_pauses_admissions_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let mut profile = control_loop_profile_defaults();
    profile.defaults.insert(
        "proactive_writeback_window_bytes".to_string(),
        Value::from(3_500u64),
    );
    profile.defaults.insert(
        "writeback_max_bytes_per_sec_min".to_string(),
        Value::from(1_000_000u64),
    );
    profile.defaults.insert(
        "writeback_max_bytes_per_sec_max".to_string(),
        Value::from(4_000_000u64),
    );
    let mut thresholds = shared_thresholds();
    thresholds.dirty_headroom_min_bytes = 4_096;

    let decision = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: false,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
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
        cert_shared_vcpu_profile: true,
        cert_claim_scope_override: None,
        scheduler_thresholds: thresholds,
        scheduler_signals: SchedulerSignals {
            dirty_headroom_bytes: 3_000,
            ..normal_signals()
        },
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 101,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect("drift tick");

    assert!(decision.control_loop_output.pause_admissions);
    assert_eq!(
        decision
            .control_loop_output
            .writeback_max_bytes_per_sec_effective,
        4_000_000
    );
}
