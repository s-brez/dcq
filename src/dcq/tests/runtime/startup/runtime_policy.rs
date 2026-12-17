use super::*;

#[test]
fn runtime_startup_certified_windows_verified_syscall_guard_allows_progress_expected() {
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
    validation.append_windows_syscall_guard_verified = true;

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
    .expect_err("startup should proceed beyond windows guard and fail later on missing profile");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err
        .to_string()
        .contains("selected cert_profile from dcq_storage_profiles.v*.json"));
}

#[test]
fn runtime_startup_certified_non_authoritative_profiles_dir_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    write_append_hot_path_evidence(tmp.path(), &[], 0);
    let path1 = tmp.path().join("dcq_storage_profiles.v1.json");
    let payload1 = json!({
        "cert_version": "v1",
        "profiles": [
            minimal_profile_entry("dup", "x86-64-v3")
        ]
    });
    std::fs::write(
        &path1,
        serde_json::to_vec_pretty(&payload1).expect("encode payload1"),
    )
    .expect("write path1");
    let selected = load_storage_profiles_file(&path1)
        .expect("load profiles")
        .profiles
        .into_iter()
        .find(|profile| profile.cert_profile_id == "dup")
        .expect("select dup profile");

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
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&selected),
        cert_profile_id: Some("dup"),
        cert_profiles_dir: Some(tmp.path()),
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
    .expect_err("certified startup must reject non-authoritative cert profiles directory");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("source-of-truth path"));
}

#[test]
fn runtime_startup_certified_build_specialization_fail_closed_expected() {
    let profiles_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles =
        load_storage_profiles_file(&profiles_path).expect("load source-of-truth profiles");
    let selected = profiles
        .profiles
        .into_iter()
        .find(|profile| profile.cert_profile_id == "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu profile");
    let selected_profile_id = selected.cert_profile_id.clone();
    let selected_target_cpu = selected.target_cpu.clone();
    let cert_profiles_dir = profiles_path.parent().expect("profiles dir");

    let expected_detail = if matches!(
        compiled_cert_profile_class(),
        CompiledCertProfileClass::Generic
    ) {
        Some("compile-time certified profile artifact lock")
    } else if option_env!("DCQ_BUILD_TAG").is_none() {
        Some("DCQ_BUILD_TAG is required")
    } else if selected_target_cpu
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
    {
        Some("profile target_cpu is required")
    } else if option_env!("DCQ_BUILD_TARGET_CPU").is_none() {
        Some("DCQ_BUILD_TARGET_CPU is required")
    } else if option_env!("DCQ_BUILD_TARGET_CPU") != selected_target_cpu.as_deref() {
        Some("DCQ_BUILD_TARGET_CPU must match selected profile target_cpu")
    } else if option_env!("DCQ_BUILD_PANIC_STRATEGY").is_none() {
        Some("DCQ_BUILD_PANIC_STRATEGY is required")
    } else if option_env!("DCQ_BUILD_PANIC_STRATEGY") != Some("abort") || !cfg!(panic = "abort") {
        Some("certified builds require panic=abort specialization")
    } else {
        let lto_ok = matches!(
            option_env!("DCQ_BUILD_LTO"),
            Some("1" | "true" | "yes" | "on" | "thin" | "fat")
        );
        if !lto_ok {
            Some("certified builds require LTO specialization")
        } else {
            None
        }
    };

    // If all specialization metadata is provided and valid for this build,
    // this gate is already satisfied and later startup checks own the outcome.
    let Some(expected_detail) = expected_detail else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    write_append_hot_path_evidence(tmp.path(), &[], 0);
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
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&selected),
        cert_profile_id: Some(selected_profile_id.as_str()),
        cert_profiles_dir: Some(cert_profiles_dir),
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
    .expect_err("certified startup must fail closed when build specialization metadata is missing");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(
        err.to_string().contains(expected_detail),
        "unexpected error: {err}"
    );
}

#[test]
fn runtime_startup_emits_missing_cert_artifact_reason_expected() {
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
    let decision = run_runtime_startup(RuntimeStartupInput {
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
    .expect("runtime startup");

    assert!(decision
        .cert_evaluation
        .reasons
        .iter()
        .any(|reason| reason == "NOT_CERTIFIED_ARTIFACT_MISSING_cert_state"));
}

#[test]
fn runtime_startup_emits_tuning_lock_digest_mismatch_reason_expected() {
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
    std::fs::write(
        tmp.path().join("tuning_plan_digest.json"),
        br#"{"tuning_plan_digest":"digest-a"}"#,
    )
    .expect("write tuning_plan_digest artifact");
    write_runtime_tuning_lock_artifact(
        tmp.path(),
        "digest-b",
        json!({
            "commit_max_delay_us": 50,
            "raw_streaming_store_cutoff_bytes": 0,
            "seal_controller_mode": "seal_by_flag",
            "streaming_store_cutoff_bytes": 0
        }),
    );

    let decision = run_runtime_startup(RuntimeStartupInput {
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
    .expect("runtime startup");

    assert!(decision
        .cert_evaluation
        .reasons
        .iter()
        .any(|reason| reason == "NOT_CERTIFIED_CONFIG_OVERRIDE"));
}

#[test]
fn runtime_startup_retention_feasibility_disabled_fail_closed_expected() {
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
    validation.retention_feasibility_check_enabled = false;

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
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("retention feasibility gate disablement must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_startup_retention_target_below_48h_fail_closed_expected() {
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
    let retention_below_floor = [RuntimeRetentionPartitionInput {
        expected_peak_ingest_bytes_per_sec: 100,
        retention_target_s: Some(172_799),
        retention_safety_factor: Some(1.0),
    }];
    validation.retention_partitions = &retention_below_floor;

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
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("retention target below 48h must fail closed");
    assert!(matches!(err, DcqError::InvalidFormat(_, _)));
}

#[test]
fn runtime_startup_retention_feasibility_uses_profile_defaults_expected() {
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
    let retention_from_profile = [RuntimeRetentionPartitionInput {
        expected_peak_ingest_bytes_per_sec: 100,
        retention_target_s: None,
        retention_safety_factor: None,
    }];
    validation.retention_partitions = &retention_from_profile;
    let mut profile = background_io_profile(false, "", 0, 0, 0, 0, 1.0);
    profile
        .defaults
        .insert("retention_target_s".to_string(), Value::from(172_800));
    profile
        .defaults
        .insert("retention_safety_factor".to_string(), Value::from(1.0));

    let decision = run_runtime_startup(RuntimeStartupInput {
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
    .expect("retention defaults from profile");
    assert_eq!(
        decision.transport_dispatch_binding.transport_profile_id(),
        "custom.v1"
    );
}

#[test]
fn runtime_startup_retention_feasibility_missing_defaults_fail_closed_expected() {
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
    let missing_defaults = [RuntimeRetentionPartitionInput {
        expected_peak_ingest_bytes_per_sec: 100,
        retention_target_s: None,
        retention_safety_factor: None,
    }];
    validation.retention_partitions = &missing_defaults;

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
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("retention defaults missing must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn certified_environment_reason_gating_shared_vcpu_expected() {
    let reasons = vec![NotCertifiedReasonCode::Env {
        detail: "CPU_SIGNALS_UNAVAILABLE".to_string(),
    }];
    validate_certified_environment_reasons(true, true, true, &reasons)
        .expect("shared-vcpu full signal loss may degrade");

    let interference_only = vec![NotCertifiedReasonCode::Interference];
    validate_certified_environment_reasons(true, true, false, &interference_only)
        .expect("shared-vcpu sustained interference may degrade to non-certified");

    let mixed_non_fatal = vec![
        NotCertifiedReasonCode::Env {
            detail: "CPU_SIGNALS_UNAVAILABLE".to_string(),
        },
        NotCertifiedReasonCode::Interference,
    ];
    validate_certified_environment_reasons(true, true, true, &mixed_non_fatal)
        .expect("shared-vcpu mixed non-fatal reasons should remain non-fatal");

    let err = validate_certified_environment_reasons(true, true, false, &reasons)
        .expect_err("partial signal availability must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let mixed_reasons = vec![
        NotCertifiedReasonCode::Env {
            detail: "CPU_SIGNALS_UNAVAILABLE".to_string(),
        },
        NotCertifiedReasonCode::EnvWsl2,
    ];
    let err = validate_certified_environment_reasons(true, true, true, &mixed_reasons)
        .expect_err("non-signal reasons remain fail-closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn non_certified_environment_reason_gating_mnt_path_fail_closed_expected() {
    let reasons = vec![NotCertifiedReasonCode::Env {
        detail: "MNT_PATH".to_string(),
    }];
    let err = validate_certified_environment_reasons(false, false, false, &reasons)
        .expect_err("paths under /mnt must fail closed for all DCQ runs");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_startup_non_certified_blocking_isolation_enforced_expected() {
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
    validation.barrier_on_dedicated_thread = false;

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
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("non-certified startup must still enforce blocking-isolation");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
