use super::*;

#[test]
fn runtime_startup_certified_barrier_async_runtime_fail_closed_expected() {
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
    validation.durability_io_on_async_runtime = true;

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
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("certified startup must fail closed when durability IO is on async runtime");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
#[cfg(target_os = "linux")]
fn runtime_startup_certified_linux_requires_seccomp_verified_expected() {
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
    validation.append_seccomp_filter_installed_verified = false;
    validation.append_seccomp_filter_auto_install_attempt = false;
    validation.append_seccomp_filter_install_verifier = None;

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
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("certified linux startup must require seccomp installation+verification");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("seccomp"));
}

#[cfg(target_os = "linux")]
fn seccomp_install_hook_verified() -> dcq::Result<dcq::AppendSeccompVerification> {
    Ok(dcq::AppendSeccompVerification {
        verified: true,
        thread_id: current_test_thread_id(),
    })
}

#[cfg(target_os = "linux")]
fn seccomp_install_hook_not_verified() -> dcq::Result<dcq::AppendSeccompVerification> {
    Ok(dcq::AppendSeccompVerification {
        verified: false,
        thread_id: current_test_thread_id(),
    })
}

#[cfg(target_os = "linux")]
const SECCOMP_NO_HOOK_CHILD_ENV: &str = "DCQ_RUNTIME_SECCOMP_NO_HOOK_CHILD";

#[cfg(target_os = "linux")]
fn run_seccomp_auto_install_without_hook_case() -> std::result::Result<(), String> {
    let tmp = tempfile::tempdir().map_err(|err| format!("tempdir: {err}"))?;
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
    validation.append_seccomp_filter_installed_verified = false;
    validation.append_seccomp_filter_auto_install_attempt = true;
    validation.append_seccomp_filter_install_verifier = None;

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
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("startup should proceed past seccomp gate and fail on missing cert profile");
    let detail = err.to_string();
    if detail.contains("selected cert_profile from dcq_storage_profiles.v*.json")
        && !detail.contains("seccomp")
    {
        Ok(())
    } else {
        Err(format!("unexpected startup error detail: {detail}"))
    }
}

#[cfg(target_os = "linux")]
#[test]
fn runtime_startup_certified_linux_seccomp_auto_install_hook_expected() {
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
    validation.append_seccomp_filter_installed_verified = false;
    validation.append_seccomp_filter_auto_install_attempt = true;
    validation.append_seccomp_filter_install_verifier = Some(seccomp_install_hook_verified);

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
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("startup should proceed past seccomp gate and fail later on missing cert profile");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err
        .to_string()
        .contains("selected cert_profile from dcq_storage_profiles.v*.json"));
}

#[cfg(target_os = "linux")]
#[test]
fn runtime_startup_certified_linux_seccomp_auto_install_no_hook_expected() {
    if std::env::var_os(SECCOMP_NO_HOOK_CHILD_ENV).is_some() {
        let code = match run_seccomp_auto_install_without_hook_case() {
            Ok(()) => 0,
            Err(_) => 1,
        };
        std::process::exit(code);
    }

    let current_exe = std::env::current_exe().expect("resolve current test binary");
    let output = std::process::Command::new(current_exe)
        .arg("--exact")
        .arg("runtime_startup_certified_linux_seccomp_auto_install_no_hook_expected")
        .arg("--nocapture")
        .env(SECCOMP_NO_HOOK_CHILD_ENV, "1")
        .output()
        .expect("spawn seccomp no-hook child process");

    assert!(
        output.status.success(),
        "seccomp no-hook child failed: status={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn runtime_startup_certified_linux_seccomp_auto_install_hook_false_expected() {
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
    validation.append_seccomp_filter_installed_verified = false;
    validation.append_seccomp_filter_auto_install_attempt = true;
    validation.append_seccomp_filter_install_verifier = Some(seccomp_install_hook_not_verified);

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
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("certified startup must fail when seccomp auto-install hook does not verify");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("seccomp"));
}

#[cfg(target_os = "linux")]
#[test]
fn runtime_startup_certified_linux_append_thread_tid_mismatch_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    write_required_cert_artifacts(tmp.path(), None);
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
    validation.append_seccomp_filter_installed_verified = false;
    validation.append_seccomp_filter_auto_install_attempt = true;
    validation.append_seccomp_filter_install_verifier = Some(seccomp_install_hook_verified);
    validation.append_thread_tid = Some(current_test_thread_id().saturating_add(1));
    let cert_profile = control_loop_profile_defaults();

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
        cert_profile: Some(&cert_profile),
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
    .expect_err("certified startup must fail when append-thread tid attestation mismatches");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("thread id mismatch"));
}

#[test]
fn runtime_startup_certified_windows_requires_syscall_guard_verified_expected() {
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
    validation.append_windows_syscall_guard_verified = false;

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
    .expect_err("certified windows startup must require tracing/equivalent syscall guard");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("equivalent syscall guard"));
}
