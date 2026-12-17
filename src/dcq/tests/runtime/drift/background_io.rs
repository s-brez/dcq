use super::*;

#[test]
fn runtime_drift_tick_shared_vcpu_yield_priority_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let decision = run_runtime_drift_tick(RuntimeDriftTickInput {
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
        cert_shared_vcpu_profile: true,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: SchedulerSignals {
            cpu_pressure_some_avg10: Some(0.0),
            cpu_pressure_full_avg10: Some(0.0),
            io_pressure_some_avg10: Some(0.0),
            io_pressure_full_avg10: Some(0.0),
            cpu_throttle_ratio: None,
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
            scrubber_deadline: true,
            pruning_headroom: true,
            cache_eviction_behind_downstream_ack: true,
            manifest_maintenance: true,
        },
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
    .expect("tick due to maintenance role");
    assert_eq!(
        decision.maintenance_role,
        Some(SchedulerMaintenanceRole::ScrubberDeadline)
    );
    assert!(!decision.background_io_budget_deferred);
    assert!(decision.transport_epoch_action.is_none());
}

#[test]
fn runtime_drift_tick_background_io_budget_defers_manifest_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let profile = background_io_profile(false, "", 0, 0, 64, 32, 0.5);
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
        scheduler_signals: SchedulerSignals {
            cpu_pressure_some_avg10: Some(0.6),
            cpu_pressure_full_avg10: Some(0.0),
            io_pressure_some_avg10: Some(0.0),
            io_pressure_full_avg10: Some(0.0),
            cpu_throttle_ratio: Some(0.0),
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
    .expect("drift tick");
    assert_eq!(decision.maintenance_role, None);
    assert!(decision.background_io_budget_deferred);
}

#[test]
fn runtime_drift_tick_background_io_budget_bypasses_disk_emergency_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let profile = background_io_profile(false, "", 0, 0, 1, 1, 0.5);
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
        scheduler_signals: SchedulerSignals {
            cpu_pressure_some_avg10: Some(0.7),
            cpu_pressure_full_avg10: Some(0.3),
            io_pressure_some_avg10: Some(0.7),
            io_pressure_full_avg10: Some(0.3),
            cpu_throttle_ratio: Some(0.0),
            steal_ratio: Some(0.0),
            dirty_headroom_bytes: 4096,
            barrier_duration_p95_us: None,
            barrier_duration_p99_us: None,
            tailer_lag_records: None,

            scheduler_gap_us: None,

            wake_to_run_p99_us: None,
        },
        maintenance_requests: SchedulerMaintenanceRequests {
            disk_budget_emergency: true,
            scrubber_deadline: false,
            pruning_headroom: false,
            cache_eviction_behind_downstream_ack: false,
            manifest_maintenance: false,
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
    .expect("drift tick");
    assert_eq!(
        decision.maintenance_role,
        Some(SchedulerMaintenanceRole::DiskBudgetEmergency)
    );
    assert!(!decision.background_io_budget_deferred);
}

#[test]
fn runtime_lifecycle_controller_background_io_token_budget_persists_across_ticks_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let members = vec![
        RedundancyMember {
            node_id: "node-a".to_string(),
            fault_domain_id: "az1".to_string(),
            live: true,
        },
        RedundancyMember {
            node_id: "node-b".to_string(),
            fault_domain_id: "az2".to_string(),
            live: true,
        },
    ];
    let edge = capabilities("custom.v1");
    let agg = capabilities("custom.v1");
    let manifest = transport_manifest(&edge);
    let partition_keys = partition_keys();
    let profile = background_io_profile(false, "", 0, 0, 100_000, 100, 1.0);
    let mut controller = RuntimeLifecycleController::new(0);
    controller
        .startup(RuntimeStartupInput {
            startup_validation: startup_validation(&partition_keys),
            startup_recovery: startup_recovery(),
            control_plane: StartupControlPlaneBindingInput {
                local_node_id: "node-a",
                redundancy_min_edges: 2,
                redundancy_members: &members,
                redundancy_status_epoch: 3,
                redundancy_status_authenticated: true,
                redundancy_status_authorized: true,
                redundancy_status_evidence: signed_redundancy_status_evidence(&members, 3),
                configured_transport_profile_id: "custom.v1",
                adapter_transport_profile_id: "custom.v1",
                edge_capabilities: &edge,
                aggregator_capabilities: &agg,
            },
            transport: RuntimeTransportStartupInput {
                transport_capability_manifest: &manifest,
                authenticated_publisher_node_id: "node-a",
                jetstream: None,
            },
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
        })
        .expect("startup");

    let first = controller
        .drift_tick(RuntimeDriftTickInput {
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
            last_drift_check_seconds: 0,
            now_seconds: 1,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("first drift");
    assert_eq!(
        first.maintenance_role,
        Some(SchedulerMaintenanceRole::ManifestMaintenance)
    );
    assert!(!first.background_io_budget_deferred);

    let second = controller
        .drift_tick(RuntimeDriftTickInput {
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
            last_drift_check_seconds: 0,
            now_seconds: 1,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("second drift");
    assert_eq!(second.maintenance_role, None);
    assert!(second.background_io_budget_deferred);

    let third = controller
        .drift_tick(RuntimeDriftTickInput {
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
            last_drift_check_seconds: 0,
            now_seconds: 2,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("third drift");
    assert_eq!(
        third.maintenance_role,
        Some(SchedulerMaintenanceRole::ManifestMaintenance)
    );
    assert!(!third.background_io_budget_deferred);
}
