use super::*;

#[test]
fn runtime_startup_certified_hot_path_evidence_drives_policy_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_append_hot_path_evidence(tmp.path(), &["clock_gettime"], 0);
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
    validation.append_hot_path_observed_syscalls = &[];
    validation.append_hot_path_observed_alloc_count = 0;
    let profile = control_loop_profile_defaults();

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
        cert_shared_vcpu_profile: true,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("attested syscall evidence must hard-stop certified startup");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_startup_non_certified_append_observations_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_append_hot_path_evidence(tmp.path(), &["clock_gettime"], 1);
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
    let validation = startup_validation(&partition_keys);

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
    .expect_err("startup must hard-stop when append hot-path observations violate policy");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_startup_non_certified_legacy_append_observations_enforced_without_artifact_expected() {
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
    validation.append_hot_path_observed_syscalls = &["clock_gettime"];
    validation.append_hot_path_observed_alloc_count = 1;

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
    .expect_err("legacy caller-supplied hot-path observations must drive enforcement");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_startup_non_certified_legacy_append_lock_observations_enforced_without_artifact_expected(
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
    let mut validation = startup_validation(&partition_keys);
    validation.append_hot_path_observed_syscalls = &[];
    validation.append_hot_path_observed_alloc_count = 0;
    validation.append_hot_path_observed_lock_count = 1;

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
    .expect_err("legacy caller-supplied lock observations must drive enforcement");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert!(err
        .to_string()
        .contains("locks observed on append hot path after warmup"));
}

#[test]
fn runtime_startup_non_certified_legacy_append_formatting_observations_enforced_without_artifact_expected(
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
    let mut validation = startup_validation(&partition_keys);
    validation.append_hot_path_observed_syscalls = &[];
    validation.append_hot_path_observed_alloc_count = 0;
    validation.append_hot_path_observed_lock_count = 0;
    validation.append_hot_path_observed_formatting_count = 1;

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
    .expect_err("legacy caller-supplied formatting observations must drive enforcement");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert!(err
        .to_string()
        .contains("formatting/logging/tracing observed on append hot path after warmup"));
}

#[test]
fn runtime_startup_non_certified_legacy_append_atomic_rmw_observations_enforced_without_artifact_expected(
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
    let mut validation = startup_validation(&partition_keys);
    validation.append_hot_path_observed_syscalls = &[];
    validation.append_hot_path_observed_alloc_count = 0;
    validation.append_hot_path_observed_lock_count = 0;
    validation.append_hot_path_observed_atomic_rmw_count = 1;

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
    .expect_err("legacy caller-supplied atomic-rmw observations must drive enforcement");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert!(err
        .to_string()
        .contains("shared atomic read-modify-write observed on append hot path after warmup"));
}

#[test]
fn runtime_startup_certified_shared_vcpu_wake_syscalls_without_wait_profile_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_append_hot_path_evidence(tmp.path(), &["futex", "sched_yield"], 0);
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
    let validation = startup_validation(&partition_keys);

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
    .expect_err(
        "shared-vcpu wake syscalls must hard-stop when wait profile does not require wake syscalls",
    );
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_startup_certified_shared_vcpu_wake_syscalls_allowed_when_wait_profile_requires_expected()
{
    let tmp = tempfile::tempdir().expect("tempdir");
    write_append_hot_path_evidence(tmp.path(), &["futex", "sched_yield"], 0);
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
    let validation = startup_validation(&partition_keys);

    let mut profile = control_loop_profile_defaults();
    profile.defaults.insert(
        "append_wake_syscalls_required_by_wait_profile".to_string(),
        Value::Bool(true),
    );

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
        cert_shared_vcpu_profile: true,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("certified startup should continue past wait-profile-authorized wake syscalls");
    assert!(!matches!(err, DcqError::HardStop(_)));
    assert!(!err
        .to_string()
        .contains("syscalls observed on append hot path after warmup"));
}

#[test]
fn runtime_startup_certified_shared_vcpu_non_wake_syscall_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_append_hot_path_evidence(tmp.path(), &["clock_gettime"], 0);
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
    let validation = startup_validation(&partition_keys);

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
    .expect_err("certified shared-vcpu startup must hard-stop on non-wake append syscalls");
    assert!(matches!(err, DcqError::HardStop(_)));
}
