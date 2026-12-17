use super::*;

#[test]
fn runtime_startup_scrub_ioprio_observation_wired_expected() {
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
    let keys = partition_keys();

    clear_runtime_scrub_ioprio_observation();
    set_runtime_scrub_ioprio_observation(dcq::ScrubIoPriorityRuntimeInput {
        enforce_idle_ioprio: true,
        ioprio_set_attempted: true,
        requested_ioprio_class: ScrubIoPriorityClass::Idle,
        ioprio_set_errno: None,
        shared_vcpu: false,
        scrub_max_interval_would_be_missed: false,
    });

    let decision = run_runtime_startup(RuntimeStartupInput {
        startup_validation: startup_validation(&keys),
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
    })
    .expect("startup");

    let scrub = decision
        .scrub_ioprio_decision
        .expect("startup must consume scrub ioprio observation");
    assert_eq!(scrub.policy_decision, ScrubIoPriorityDecision::KeepIdle);
    assert!(!scrub.degraded_best_effort);
}

#[test]
fn runtime_drift_tick_scrub_ioprio_degraded_emits_metric_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];

    let metrics = runtime_gate_metrics_registry();
    let ioprio_before = metrics
        .counter_value("dcq_ioprio_failures_total")
        .expect("ioprio failures counter before");

    clear_runtime_scrub_ioprio_observation();
    set_runtime_scrub_ioprio_observation(dcq::ScrubIoPriorityRuntimeInput {
        enforce_idle_ioprio: true,
        ioprio_set_attempted: true,
        requested_ioprio_class: ScrubIoPriorityClass::Idle,
        ioprio_set_errno: Some(1),
        shared_vcpu: false,
        scrub_max_interval_would_be_missed: false,
    });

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
        last_drift_check_seconds: 0,
        now_seconds: 1,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect("drift tick");

    let scrub = decision
        .scrub_ioprio_decision
        .expect("drift must consume scrub ioprio observation");
    assert_eq!(scrub.policy_decision, ScrubIoPriorityDecision::KeepIdle);
    assert!(scrub.degraded_best_effort);

    let ioprio_after = metrics
        .counter_value("dcq_ioprio_failures_total")
        .expect("ioprio failures counter after");
    assert!(ioprio_after >= ioprio_before.saturating_add(1));
}

#[test]
fn runtime_drift_tick_scrub_ioprio_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];

    clear_runtime_scrub_ioprio_observation();
    set_runtime_scrub_ioprio_observation(dcq::ScrubIoPriorityRuntimeInput {
        enforce_idle_ioprio: true,
        ioprio_set_attempted: true,
        requested_ioprio_class: ScrubIoPriorityClass::Idle,
        ioprio_set_errno: None,
        shared_vcpu: true,
        scrub_max_interval_would_be_missed: true,
    });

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
        last_drift_check_seconds: 0,
        now_seconds: 1,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("shared-vcpu scrub ioprio hard-stop policy must fail closed");
    assert!(matches!(err, DcqError::HardStop(_)));
}
