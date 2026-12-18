use super::*;

#[test]
fn runtime_lifecycle_controller_control_loop_hysteresis_expected() {
    check_control_loop_hysteresis(SchedulerSignals {
        cpu_pressure_full_avg10: Some(0.3),
        ..normal_signals()
    });
}

#[test]
fn runtime_lifecycle_controller_scheduler_gap_alone_throttles_expected() {
    check_control_loop_hysteresis(SchedulerSignals {
        scheduler_gap_us: Some(5_001),
        ..normal_signals()
    });
}

#[test]
fn runtime_lifecycle_controller_wake_delay_alone_throttles_expected() {
    check_control_loop_hysteresis(SchedulerSignals {
        wake_to_run_p99_us: Some(5_001),
        ..normal_signals()
    });
}

fn check_control_loop_hysteresis(throttled_signals: SchedulerSignals) {
    check_control_loop_pacing(throttled_signals, None);
}

#[test]
fn runtime_lifecycle_controller_pressure_preserves_measured_timing() {
    // Pin the active timing inside the wider profile envelope. Verify
    // throttle, recovery, oscillation and the subsequent clear dwell.
    check_control_loop_pacing(
        SchedulerSignals {
            cpu_pressure_full_avg10: Some(0.3),
            ..normal_signals()
        },
        Some(dcq::storage::BarrierTiming {
            clean_floor_us: 10,
            epoch_us: 10,
            commit_max_delay_us: 75,
            durability_max_delay_us: 50,
        }),
    );
}

fn check_control_loop_pacing(
    throttled_signals: SchedulerSignals,
    measured: Option<dcq::storage::BarrierTiming>,
) {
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
    let mut profile = control_loop_profile_defaults();
    if let Some(timing) = measured {
        profile.defaults.insert(
            "durability_max_delay_us".into(),
            timing.durability_max_delay_us.into(),
        );
    }
    let mut controller = RuntimeLifecycleController::new_with_storage_timing(0, measured);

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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: normal_signals(),
            maintenance_requests: SchedulerMaintenanceRequests::default(),
        })
        .expect("startup");

    let oscillation_signals = SchedulerSignals {
        barrier_duration_p99_us: Some(6_000),
        tailer_lag_records: Some(20_000),
        ..throttled_signals
    };

    let tick1 = controller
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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: throttled_signals,
            maintenance_requests: SchedulerMaintenanceRequests::default(),
            append_hot_path_observed_syscalls: &[],
            append_hot_path_observed_alloc_count: 0,
            append_hot_path_observed_lock_count: 0,
            append_hot_path_observed_formatting_count: 0,
            append_hot_path_observed_atomic_rmw_count: 0,
            runtime_drift_recheck_seconds: 30,
            last_drift_check_seconds: 0,
            now_seconds: 30,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("tick1");
    assert_eq!(
        tick1
            .control_loop_output
            .writeback_max_bytes_per_sec_effective,
        1_000_000
    );
    assert!(!tick1.control_loop_output.oscillation_mode);
    assert_eq!(
        tick1.control_loop_output.durability_max_delay_us_resolved,
        50
    );

    let tick2 = controller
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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: throttled_signals,
            maintenance_requests: SchedulerMaintenanceRequests::default(),
            append_hot_path_observed_syscalls: &[],
            append_hot_path_observed_alloc_count: 0,
            append_hot_path_observed_lock_count: 0,
            append_hot_path_observed_formatting_count: 0,
            append_hot_path_observed_atomic_rmw_count: 0,
            runtime_drift_recheck_seconds: 30,
            last_drift_check_seconds: 0,
            now_seconds: 31,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("tick2");
    assert_eq!(
        tick2
            .control_loop_output
            .writeback_max_bytes_per_sec_effective,
        0
    );
    assert!(!tick2.control_loop_output.oscillation_mode);
    assert_eq!(
        tick2.control_loop_output.durability_max_delay_us_resolved,
        measured.map_or(200, |t| t.durability_max_delay_us)
    );

    let tick3 = controller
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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: oscillation_signals,
            maintenance_requests: SchedulerMaintenanceRequests::default(),
            append_hot_path_observed_syscalls: &[],
            append_hot_path_observed_alloc_count: 0,
            append_hot_path_observed_lock_count: 0,
            append_hot_path_observed_formatting_count: 0,
            append_hot_path_observed_atomic_rmw_count: 0,
            runtime_drift_recheck_seconds: 30,
            last_drift_check_seconds: 0,
            now_seconds: 32,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("tick3");
    assert_eq!(
        tick3
            .control_loop_output
            .writeback_max_bytes_per_sec_effective,
        0
    );
    assert!(!tick3.control_loop_output.oscillation_mode);

    let tick4 = controller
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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: oscillation_signals,
            maintenance_requests: SchedulerMaintenanceRequests::default(),
            append_hot_path_observed_syscalls: &[],
            append_hot_path_observed_alloc_count: 0,
            append_hot_path_observed_lock_count: 0,
            append_hot_path_observed_formatting_count: 0,
            append_hot_path_observed_atomic_rmw_count: 0,
            runtime_drift_recheck_seconds: 30,
            last_drift_check_seconds: 0,
            now_seconds: 33,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("tick4");
    assert_eq!(
        tick4
            .control_loop_output
            .writeback_max_bytes_per_sec_effective,
        0
    );
    assert!(tick4.control_loop_output.oscillation_mode);
    assert_eq!(
        tick4.control_loop_output.durability_max_delay_us_resolved,
        measured.map_or(200, |t| t.durability_max_delay_us)
    );
    if let Some(timing) = measured {
        assert_eq!(
            tick4.control_loop_output.commit_max_delay_us_resolved,
            timing.commit_max_delay_us
        );
        assert_eq!(tick4.control_loop_output.commit_max_records_resolved, 256);
    }

    let clear_signals = normal_signals();

    let tick5 = controller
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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: clear_signals,
            maintenance_requests: SchedulerMaintenanceRequests::default(),
            append_hot_path_observed_syscalls: &[],
            append_hot_path_observed_alloc_count: 0,
            append_hot_path_observed_lock_count: 0,
            append_hot_path_observed_formatting_count: 0,
            append_hot_path_observed_atomic_rmw_count: 0,
            runtime_drift_recheck_seconds: 30,
            last_drift_check_seconds: 0,
            now_seconds: 34,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("tick5");
    assert!(tick5.control_loop_output.oscillation_mode);

    let tick6 = controller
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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: clear_signals,
            maintenance_requests: SchedulerMaintenanceRequests::default(),
            append_hot_path_observed_syscalls: &[],
            append_hot_path_observed_alloc_count: 0,
            append_hot_path_observed_lock_count: 0,
            append_hot_path_observed_formatting_count: 0,
            append_hot_path_observed_atomic_rmw_count: 0,
            runtime_drift_recheck_seconds: 30,
            last_drift_check_seconds: 0,
            now_seconds: 35,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("tick6");
    assert!(tick6.control_loop_output.oscillation_mode);
    assert_eq!(
        tick6
            .control_loop_output
            .writeback_max_bytes_per_sec_effective,
        0
    );

    let tick7 = controller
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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: clear_signals,
            maintenance_requests: SchedulerMaintenanceRequests::default(),
            append_hot_path_observed_syscalls: &[],
            append_hot_path_observed_alloc_count: 0,
            append_hot_path_observed_lock_count: 0,
            append_hot_path_observed_formatting_count: 0,
            append_hot_path_observed_atomic_rmw_count: 0,
            runtime_drift_recheck_seconds: 30,
            last_drift_check_seconds: 0,
            now_seconds: 36,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("tick7");
    assert!(tick7.control_loop_output.oscillation_mode);

    let tick8 = controller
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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: clear_signals,
            maintenance_requests: SchedulerMaintenanceRequests::default(),
            append_hot_path_observed_syscalls: &[],
            append_hot_path_observed_alloc_count: 0,
            append_hot_path_observed_lock_count: 0,
            append_hot_path_observed_formatting_count: 0,
            append_hot_path_observed_atomic_rmw_count: 0,
            runtime_drift_recheck_seconds: 30,
            last_drift_check_seconds: 0,
            now_seconds: 37,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("tick8");
    assert!(tick8.control_loop_output.oscillation_mode);
    assert_eq!(
        tick8
            .control_loop_output
            .writeback_max_bytes_per_sec_effective,
        0
    );

    let tick9 = controller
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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: clear_signals,
            maintenance_requests: SchedulerMaintenanceRequests::default(),
            append_hot_path_observed_syscalls: &[],
            append_hot_path_observed_alloc_count: 0,
            append_hot_path_observed_lock_count: 0,
            append_hot_path_observed_formatting_count: 0,
            append_hot_path_observed_atomic_rmw_count: 0,
            runtime_drift_recheck_seconds: 30,
            last_drift_check_seconds: 0,
            now_seconds: 38,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("tick9");
    assert!(!tick9.control_loop_output.oscillation_mode);
    assert_eq!(
        tick9
            .control_loop_output
            .writeback_max_bytes_per_sec_effective,
        1_000_000
    );
}

#[test]
fn runtime_lifecycle_controller_blocks_ingest_when_admissions_paused_expected() {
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
            cert_shared_vcpu_profile: true,
            cert_claim_scope_override: None,
            scheduler_thresholds: thresholds,
            scheduler_signals: normal_signals(),
            maintenance_requests: SchedulerMaintenanceRequests::default(),
        })
        .expect("startup");

    let drift = controller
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
            last_drift_check_seconds: 0,
            now_seconds: 1,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("drift tick");
    assert!(drift.control_loop_output.pause_admissions);
    assert_eq!(
        drift
            .control_loop_output
            .writeback_max_bytes_per_sec_effective,
        4_000_000
    );

    let err = controller
        .no_bp_ingest_gate(RuntimeNoBpIngestInput {
            metrics: NoBpIngestMetrics::default(),
            certified: false,
            lossless_required: false,
            lossless_before: true,
            ledger_path: &tmp.path().join("ledger.log"),
            lineage: sample_lineage(),
        })
        .expect_err("ingest should pause when dirty-headroom coupling is violated");
    assert!(matches!(err, DcqError::InvalidState(_)));
}
