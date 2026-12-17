use super::*;

#[test]
fn runtime_barrier_coordinator_gate_schedules_data_before_metadata_expected() {
    let data = BarrierRequest {
        kind: BarrierKind::Data,
        path: "data-segment".into(),
        deadline_ns: 10,
        request_seq: 1,
        partition_order_key: 7,
    };
    let metadata = BarrierRequest {
        kind: BarrierKind::Metadata,
        path: "meta-segment".into(),
        deadline_ns: 5,
        request_seq: 2,
        partition_order_key: 3,
    };

    let decision = run_runtime_barrier_coordinator_gate(RuntimeBarrierCoordinatorInput {
        barrier_coordinator_enabled: true,
        append_mode: "mmap_shared_async",
        barrier_coordinator_max_in_flight: 1,
        barrier_coordinator_max_in_flight_min: Some(1),
        barrier_coordinator_max_in_flight_max: Some(4),
        now_ns: 0,
        data_requests: std::slice::from_ref(&data),
        metadata_requests: std::slice::from_ref(&metadata),
    })
    .expect("runtime barrier gate");

    assert_eq!(decision.scheduled_data, Some(data));
    assert_eq!(decision.scheduled_metadata, None);
    assert_eq!(decision.queue_depths, (0, 1));
    assert_eq!(decision.in_flight_depths, (1, 0));
}

#[test]
fn runtime_barrier_coordinator_gate_schedules_metadata_when_no_data_expected() {
    let metadata = BarrierRequest {
        kind: BarrierKind::Metadata,
        path: "meta-segment".into(),
        deadline_ns: 100,
        request_seq: 9,
        partition_order_key: 4,
    };

    let decision = run_runtime_barrier_coordinator_gate(RuntimeBarrierCoordinatorInput {
        barrier_coordinator_enabled: true,
        append_mode: "mmap_shared_async",
        barrier_coordinator_max_in_flight: 1,
        barrier_coordinator_max_in_flight_min: Some(1),
        barrier_coordinator_max_in_flight_max: Some(2),
        now_ns: 0,
        data_requests: &[],
        metadata_requests: std::slice::from_ref(&metadata),
    })
    .expect("runtime barrier gate");

    assert_eq!(decision.scheduled_data, None);
    assert_eq!(decision.scheduled_metadata, Some(metadata));
    assert_eq!(decision.queue_depths, (0, 0));
    assert_eq!(decision.in_flight_depths, (0, 1));
}

#[test]
fn runtime_startup_storage_key_requires_barrier_coordination_fail_closed_expected() {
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
    let mut profile = background_io_profile(false, "", 0, 0, 0, 0, 1.0);
    profile.raw.insert(
        "storage_key_requires_barrier_coordination".to_string(),
        Value::Bool(true),
    );

    let err = run_runtime_startup(RuntimeStartupInput {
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
        scheduler_signals: SchedulerSignals {
            barrier_duration_p99_us: Some(6_000),
            ..normal_signals()
        },
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("required barrier coordination must fail closed when disabled");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_startup_drift_cadence_not_30_fail_closed_expected() {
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
    let mut validation = startup_validation(&partition_keys);
    validation.runtime_drift_recheck_seconds = 29;

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation: validation,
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
        scheduler_signals: SchedulerSignals {
            barrier_duration_p99_us: Some(6_000),
            ..normal_signals()
        },
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("startup must fail closed when drift cadence is not fixed at 30s");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_startup_certified_shared_vcpu_startup_scan_pipeline_disabled_required_expected() {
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
    let mut startup_recovery = startup_recovery();
    startup_recovery.scan_config = RecoveryScanConfig {
        startup_scan_window_bytes: 16_384,
        startup_scan_pipeline_depth: 3,
        ..RecoveryScanConfig::default()
    };

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation: startup_validation(&partition_keys),
        startup_recovery,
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
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: None,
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
        cert_shared_vcpu_profile: true,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("certified shared-vcpu startup scan pipeline overrides must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("startup scan pipeline disabled"));
}

#[test]
fn runtime_startup_certified_windows_startup_scan_pipeline_disabled_required_expected() {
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
    let mut startup_recovery = startup_recovery();
    startup_recovery.scan_config = RecoveryScanConfig {
        startup_scan_window_bytes: 8_192,
        startup_scan_pipeline_depth: 2,
        ..RecoveryScanConfig::default()
    };

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation: startup_validation(&partition_keys),
        startup_recovery,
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
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: None,
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: true,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: true,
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
    .expect_err("certified windows startup scan pipeline overrides must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("startup scan pipeline disabled"));
}

#[test]
fn runtime_startup_certified_bare_metal_requires_normalize_into_segment_expected() {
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
    let mut profile = background_io_profile(false, "", 0, 0, 0, 0, 1.0);
    profile.host_class = Some("bare_metal".to_string());
    let mut validation = startup_validation(&partition_keys);
    validation.normalize_into_segment = false;

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation: validation,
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
    .expect_err("certified bare-metal startup must fail closed without normalize_into_segment");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_startup_certified_shared_vcpu_dbn_requires_normalize_into_segment_expected() {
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
    let profile = background_io_profile(false, "", 0, 0, 0, 0, 1.0);
    let mut validation = startup_validation(&partition_keys);
    validation.normalize_into_segment = false;
    validation.dbn_surface_validation = STARTUP_DBN_SURFACE_VALIDATION;

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation: validation,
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
    .expect_err("certified shared-vcpu startup must fail closed without normalize_into_segment");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_startup_certified_dbn_surface_micro_kernel_and_no_alloc_required_expected() {
    const MISSING_KERNEL: &[RuntimeDbnSurfaceValidationInput<'static>] =
        &[RuntimeDbnSurfaceValidationInput {
            surface_id: "market",
            source_kind: "upstream_dbn",
            enabled: true,
            micro_kernel_available: false,
            bounded_no_allocation_emission: true,
            kernel_pack_bound: true,
            kernel_identity_bound: true,
            rtype_kernel_coverage_complete: true,
            hot_field_coverage_complete: true,
            tuning_lock_bound: true,
        }];
    const MISSING_NO_ALLOC: &[RuntimeDbnSurfaceValidationInput<'static>] =
        &[RuntimeDbnSurfaceValidationInput {
            surface_id: "market",
            source_kind: "upstream_dbn",
            enabled: true,
            micro_kernel_available: true,
            bounded_no_allocation_emission: false,
            kernel_pack_bound: true,
            kernel_identity_bound: true,
            rtype_kernel_coverage_complete: true,
            hot_field_coverage_complete: true,
            tuning_lock_bound: true,
        }];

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
    let profile = background_io_profile(false, "", 0, 0, 0, 0, 1.0);

    let run_with_validation = |startup_validation: RuntimeStartupValidationInput<'_>| {
        run_runtime_startup(RuntimeStartupInput {
            startup_validation,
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
        .expect_err("certified runtime DBN surface policy must fail closed")
    };

    let mut missing_kernel = startup_validation(&partition_keys);
    missing_kernel.dbn_surface_validation = MISSING_KERNEL;
    let missing_kernel_err = run_with_validation(missing_kernel);
    assert!(matches!(missing_kernel_err, DcqError::FailClosed(_)));

    let mut missing_no_alloc = startup_validation(&partition_keys);
    missing_no_alloc.dbn_surface_validation = MISSING_NO_ALLOC;
    let missing_no_alloc_err = run_with_validation(missing_no_alloc);
    assert!(matches!(missing_no_alloc_err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_startup_path_filesystem_gates_fail_closed_expected() {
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
    let transport_manifest_input = transport_manifest(&edge);
    let partition_keys = partition_keys();

    let run_with_validation = |startup_validation: RuntimeStartupValidationInput<'_>| {
        run_runtime_startup(RuntimeStartupInput {
            startup_validation,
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
                transport_capability_manifest: &transport_manifest_input,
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
    };

    let raw = tmp.path().join("raw");
    let base = tmp.path().join("candidate");
    let quarantine = tmp.path().join("quarantine");
    let mut tier_validation = startup_validation(&partition_keys);
    tier_validation.tier_root_raw = Some(raw.as_path());
    tier_validation.tier_root_candidate = Some(base.as_path());
    tier_validation.tier_root_quarantine = Some(quarantine.as_path());
    tier_validation.tier_root_raw_candidate_must_differ = true;
    tier_validation.tier_root_quarantine_may_differ = false;
    let tier_err = run_with_validation(tier_validation)
        .expect_err("tier filesystem mismatch must fail closed");
    let tier_message = tier_err.to_string();
    assert!(matches!(tier_err, DcqError::FailClosed(_)));
    assert!(
        tier_message.contains("dcq_root_raw and dcq_root_candidate"),
        "unexpected tier error: {tier_message}"
    );

    let mut manifest_validation = startup_validation(&partition_keys);
    manifest_validation.segment_manifest_enabled = true;
    manifest_validation.segment_manifest_path = Some(Path::new(""));
    manifest_validation.segment_manifest_partition_dir = Some(tmp.path());
    let manifest_err = run_with_validation(manifest_validation)
        .expect_err("invalid segment manifest path must fail closed");
    let manifest_message = manifest_err.to_string();
    assert!(matches!(
        manifest_err,
        DcqError::FailClosed(_) | DcqError::InvalidBinary(_)
    ));
    assert!(
        manifest_message.contains("manifest path"),
        "unexpected manifest error: {manifest_message}"
    );

    let mut tuning_validation = startup_validation(&partition_keys);
    tuning_validation.tuning_partition_dir = Some(tmp.path());
    tuning_validation.tuning_report_path = Some(Path::new(""));
    tuning_validation.tuning_lock_path = Some(Path::new(""));
    tuning_validation.tuning_surface_schema_path = Some(Path::new(""));
    let tuning_err =
        run_with_validation(tuning_validation).expect_err("invalid tuning paths must fail closed");
    let tuning_message = tuning_err.to_string();
    assert!(matches!(tuning_err, DcqError::FailClosed(_)));
    assert!(
        tuning_message.contains("tuning path"),
        "unexpected tuning error: {tuning_message}"
    );
}
