use super::*;

#[test]
fn runtime_startup_tuning_surface_schema_alignment_expected() {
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
    write_matching_tuning_digest_artifacts(tmp.path(), None);

    let tuning_report_path = tmp.path().join("tuning_report.json");
    let tuning_lock_path = tmp.path().join("dcq_tuning_lock.json");
    let tuning_schema_path = tmp.path().join("tuning_surface_schema.json");

    run_runtime_startup(RuntimeStartupInput {
        startup_validation: {
            let mut validation = startup_validation(&partition_keys);
            validation.tuning_partition_dir = Some(tmp.path());
            validation.tuning_report_path = Some(tuning_report_path.as_path());
            validation.tuning_lock_path = Some(tuning_lock_path.as_path());
            validation.tuning_surface_schema_path = Some(tuning_schema_path.as_path());
            validation
        },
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
    })
    .expect("runtime startup with aligned tuning surface");
}

#[test]
fn runtime_startup_tuning_surface_schema_mismatch_fail_closed_expected() {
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
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    std::fs::write(
        tmp.path().join("tuning_surface_schema.json"),
        serde_json::to_vec(&json!({
            "knobs": [
                {
                    "name": "commit_max_delay_us",
                    "type": "u64",
                    "default": 50,
                    "objective_class": "durability_latency_primary",
                    "plane": "durability",
                    "measurement_hook": "dcq_commit_latency_us"
                },
                {
                    "name": "seal_controller_mode",
                    "type": "enum",
                    "default": "seal_by_flag",
                    "read_only": true,
                    "objective_class": "durability_latency_primary",
                    "plane": "durability",
                    "measurement_hook": "dcq_commit_latency_us"
                },
                {
                    "name": "streaming_store_cutoff_bytes",
                    "type": "u64",
                    "default": 0,
                    "certified_bounds": {"min": 0, "max": 1048576},
                    "objective_class": "throughput_secondary",
                    "plane": "throughput",
                    "measurement_hook": "dcq_raw_streaming_store_bytes_total",
                    "candidate_set": [0, 262144, 524288]
                }
            ],
            "objective_metrics": [
                "visibility_p99_99_us",
                "commit_p99_us",
                "throughput_records_per_sec",
                "writeback_lag_bytes_at_barrier_issue"
            ]
        }))
        .expect("encode tuning surface schema"),
    )
    .expect("write tuning surface schema");

    let tuning_report_path = tmp.path().join("tuning_report.json");
    let tuning_lock_path = tmp.path().join("dcq_tuning_lock.json");
    let tuning_schema_path = tmp.path().join("tuning_surface_schema.json");

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation: {
            let mut validation = startup_validation(&partition_keys);
            validation.tuning_partition_dir = Some(tmp.path());
            validation.tuning_report_path = Some(tuning_report_path.as_path());
            validation.tuning_lock_path = Some(tuning_lock_path.as_path());
            validation.tuning_surface_schema_path = Some(tuning_schema_path.as_path());
            validation
        },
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
    })
    .expect_err("runtime startup with schema omission must fail closed");

    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_startup_tuning_surface_schema_metadata_omission_fail_closed_expected() {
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
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    std::fs::write(
        tmp.path().join("tuning_surface_schema.json"),
        serde_json::to_vec(&json!({
            "knobs": [
                {
                    "name": "commit_max_delay_us",
                    "type": "u64",
                    "default": 50,
                    "objective_class": "durability_latency_primary",
                    "plane": "durability",
                    "measurement_hook": "dcq_commit_latency_us"
                },
                {
                    "name": "seal_controller_mode",
                    "type": "enum",
                    "default": "seal_by_flag",
                    "certified_bounds": {"min": 0, "max": 1},
                    "read_only": true,
                    "objective_class": "durability_latency_primary",
                    "plane": "durability",
                    "measurement_hook": "dcq_commit_latency_us"
                },
                {
                    "name": "streaming_store_cutoff_bytes",
                    "type": "u64",
                    "default": 0,
                    "certified_bounds": {"min": 0, "max": 1048576},
                    "objective_class": "throughput_secondary",
                    "plane": "throughput",
                    "measurement_hook": "dcq_raw_streaming_store_bytes_total",
                    "candidate_set": [0, 262144, 524288]
                },
                {
                    "name": "raw_streaming_store_cutoff_bytes",
                    "type": "u64",
                    "default": 0,
                    "certified_bounds": {"min": 0, "max": 1048576},
                    "objective_class": "throughput_secondary",
                    "plane": "throughput",
                    "measurement_hook": "dcq_raw_streaming_store_bytes_total",
                    "candidate_set": [0, 262144, 524288]
                }
            ],
            "objective_metrics": [
                "visibility_p99_99_us",
                "commit_p99_us",
                "throughput_records_per_sec",
                "writeback_lag_bytes_at_barrier_issue"
            ]
        }))
        .expect("encode malformed tuning surface schema"),
    )
    .expect("write malformed tuning surface schema");

    let tuning_report_path = tmp.path().join("tuning_report.json");
    let tuning_lock_path = tmp.path().join("dcq_tuning_lock.json");
    let tuning_schema_path = tmp.path().join("tuning_surface_schema.json");

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation: {
            let mut validation = startup_validation(&partition_keys);
            validation.tuning_partition_dir = Some(tmp.path());
            validation.tuning_report_path = Some(tuning_report_path.as_path());
            validation.tuning_lock_path = Some(tuning_lock_path.as_path());
            validation.tuning_surface_schema_path = Some(tuning_schema_path.as_path());
            validation
        },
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
    })
    .expect_err("runtime startup with malformed schema metadata must fail closed");

    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_startup_tuning_lock_host_signature_mismatch_fail_closed_expected() {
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
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    let mut lock: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("dcq_tuning_lock.json")).expect("read tuning lock"),
    )
    .expect("parse tuning lock");
    lock["host_signature_hash"] = Value::String(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string(),
    );
    std::fs::write(
        tmp.path().join("dcq_tuning_lock.json"),
        serde_json::to_vec(&lock).expect("encode altered tuning lock"),
    )
    .expect("write altered tuning lock");

    let tuning_report_path = tmp.path().join("tuning_report.json");
    let tuning_lock_path = tmp.path().join("dcq_tuning_lock.json");
    let tuning_schema_path = tmp.path().join("tuning_surface_schema.json");

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation: {
            let mut validation = startup_validation(&partition_keys);
            validation.tuning_partition_dir = Some(tmp.path());
            validation.tuning_report_path = Some(tuning_report_path.as_path());
            validation.tuning_lock_path = Some(tuning_lock_path.as_path());
            validation.tuning_surface_schema_path = Some(tuning_schema_path.as_path());
            validation
        },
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
    })
    .expect_err("runtime startup with host signature mismatch must fail closed");

    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_startup_tuning_lock_metadata_omission_fail_closed_expected() {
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
    write_matching_tuning_digest_artifacts(tmp.path(), None);
    let mut lock: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("dcq_tuning_lock.json")).expect("read tuning lock"),
    )
    .expect("parse tuning lock");
    let lock_object = lock
        .as_object_mut()
        .expect("tuning lock artifact must be an object");
    lock_object.remove("objective_metrics");
    std::fs::write(
        tmp.path().join("dcq_tuning_lock.json"),
        serde_json::to_vec(&lock).expect("encode altered tuning lock"),
    )
    .expect("write altered tuning lock");

    let tuning_report_path = tmp.path().join("tuning_report.json");
    let tuning_lock_path = tmp.path().join("dcq_tuning_lock.json");
    let tuning_schema_path = tmp.path().join("tuning_surface_schema.json");

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation: {
            let mut validation = startup_validation(&partition_keys);
            validation.tuning_partition_dir = Some(tmp.path());
            validation.tuning_report_path = Some(tuning_report_path.as_path());
            validation.tuning_lock_path = Some(tuning_lock_path.as_path());
            validation.tuning_surface_schema_path = Some(tuning_schema_path.as_path());
            validation
        },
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
    })
    .expect_err("runtime startup with missing lock metadata must fail closed");

    assert!(matches!(err, DcqError::FailClosed(_)));
}
