use super::*;

#[test]
fn runtime_lifecycle_controller_wires_runtime_and_tier_gates_expected() {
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
    let mut controller = RuntimeLifecycleController::new(100);

    let startup = controller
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
    assert_eq!(
        startup.transport_dispatch_binding.transport_profile_id(),
        "custom.v1"
    );

    let drift = controller
        .drift_tick(RuntimeDriftTickInput {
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
            now_seconds: 130,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("drift");
    assert!(drift.drift_recheck_due);
    assert_eq!(controller.last_drift_check_seconds(), 130);

    controller
        .record_raw_commit(
            &sample_identity(),
            SourceKind::RawCapture,
            true,
            &tmp.path().join("ledger.log"),
        )
        .expect("raw commit");
    let eligibility_table = runtime_eligibility_table();
    controller
        .record_normalization_attempt(default_normalization_input(&eligibility_table))
        .expect("normalization");
    let mut coalescer = runtime_replay_admission_coalescer();
    controller
        .record_replay_admission_commit(&mut coalescer, admit_terminal_range(0), 10, false)
        .expect("replay_admission");

    let update = sample_update(120);
    let subject = encode_acceptance_cursor_subject(
        &update.node_id,
        &update.subject,
        &update.payload_lineage_id,
        &update.normalization_profile_id,
    );
    let acceptance_cursor_log_path = tmp.path().join("acceptance_cursor.log");
    let decision = controller
        .acceptance_cursor_gate(
            RuntimeAcceptanceCursorInput {
                auth_config: &acceptance_cursor_auth_config(),
                acceptance_cursor_subject: &subject,
                candidate_update: &update,
                expected_identity: AcceptanceCursorIdentityTuple {
                    node_id: "node-a",
                    subject: "md.EXAMPLE.market",
                    payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                },
                ledger_path: &tmp.path().join("ledger.log"),
                acceptance_cursor_log_path: Some(&acceptance_cursor_log_path),
                previous_update: Some(&sample_update(100)),
                retained_replay_floor_seq: 0,
                replay_extent_seq: 1000,
                local_epoch: 1,
                contiguous_prefix_proof: Some(contiguous_prefix_proof(&update)),
                ownership_fence: Some(default_ownership_fence()),
            },
            publisher_tailer_io_ok(),
        )
        .expect("acceptance cursor");
    assert_eq!(decision.auth_decision, AcceptanceCursorAuthDecision::Accept);
    assert_eq!(
        decision.update_decision,
        Some(AcceptanceCursorUpdateDecision::Advance)
    );
    assert_eq!(controller.latest_acceptance_cursor(), Some(&update));
}

#[test]
fn runtime_lifecycle_controller_certified_shared_vcpu_tick_cadence_miss_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    let observed_probe_ids = required_probe_ids_for_test();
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
    let profile = control_loop_profile_defaults();
    let mut controller = RuntimeLifecycleController::new(100);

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
            observed_probe_ids: Some(observed_probe_ids.as_slice()),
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

    controller
        .drift_tick(RuntimeDriftTickInput {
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
            now_seconds: 101,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("first certified shared-vcpu tick");

    let err = controller
        .drift_tick(RuntimeDriftTickInput {
            certified_requested: true,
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
            last_drift_check_seconds: 0,
            now_seconds: 103,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect_err("certified shared-vcpu control-loop cadence misses must fail closed");

    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("control-loop cadence miss"));
}

#[test]
fn runtime_lifecycle_controller_certified_shared_vcpu_single_background_lane_same_thread_expected()
{
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    let observed_probe_ids = required_probe_ids_for_test();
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
    let profile = control_loop_profile_defaults();
    let mut controller = RuntimeLifecycleController::new(100);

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
            observed_probe_ids: Some(observed_probe_ids.as_slice()),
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

    controller
        .drift_tick(RuntimeDriftTickInput {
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
            now_seconds: 101,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("first certified shared-vcpu tick");

    let decision = controller
        .drift_tick(RuntimeDriftTickInput {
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
            now_seconds: 102,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("second certified shared-vcpu tick on same background lane");

    assert!(!decision.drift_recheck_due);
}

#[test]
fn runtime_lifecycle_controller_certified_shared_vcpu_background_lane_thread_hop_fail_closed_expected(
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    let observed_probe_ids = required_probe_ids_for_test();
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
    let profile = control_loop_profile_defaults();
    let mut controller = RuntimeLifecycleController::new(100);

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
            observed_probe_ids: Some(observed_probe_ids.as_slice()),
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

    controller
        .drift_tick(RuntimeDriftTickInput {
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
            now_seconds: 101,
            redundancy_status: None,
            transport_epoch: None,
            prune_gate: None,
        })
        .expect("first certified shared-vcpu tick");

    let cert_path = tmp.path().to_path_buf();
    let profile_for_thread = profile.clone();
    let observed_probe_ids_for_thread = observed_probe_ids.clone();
    let err = thread::spawn(move || {
        let cert_paths = [cert_path.as_path()];
        controller
            .drift_tick(RuntimeDriftTickInput {
                certified_requested: true,
                cert_paths: &cert_paths,
                cert_profile: Some(&profile_for_thread),
                cert_profile_id: None,
                cert_profiles_dir: None,
                observed_probe_ids: Some(observed_probe_ids_for_thread.as_slice()),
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
                now_seconds: 102,
                redundancy_status: None,
                transport_epoch: None,
                prune_gate: None,
            })
            .expect_err(
                "certified shared-vcpu background lane thread hop must fail closed at runtime",
            )
    })
    .join()
    .expect("join runtime thread");

    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err
        .to_string()
        .contains("background-agent lane thread id mismatch"));
}
