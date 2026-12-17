use super::*;

#[test]
fn startup_control_plane_runtime_gate_expected() {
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
    let redundancy_allowlist = redundancy_signer_allowlist();
    let redundancy_signature = redundancy_status_signature(
        &redundancy_allowlist,
        &members,
        RedundancySignatureInput {
            venue: "EXAMPLE",
            surface: Some("market"),
            observed_at_ns: 100,
            lease_expires_ns: 200,
            now_ns: 150,
            epoch: 3,
            redundancy_min_edges: 2,
        },
    );
    let partition_keys = vec![
        "node-a/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .to_string(),
    ];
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
            redundancy_status_evidence: RedundancyStatusEvidence {
                venue: "EXAMPLE",
                surface: Some("market"),
                expected_venue: "EXAMPLE",
                expected_surface: Some("market"),
                observed_at_ns: 100,
                lease_expires_ns: 200,
                now_ns: 150,
                signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
                signature_ed25519: &redundancy_signature,
                signer_allowlist: &redundancy_allowlist,
            },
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
        scheduler_thresholds: SchedulerThresholds {
            cpu_pressure_some_avg10_threshold: 0.5,
            cpu_pressure_full_avg10_threshold: 0.2,
            io_pressure_some_avg10_threshold: 0.5,
            io_pressure_full_avg10_threshold: 0.2,
            cpu_throttle_ratio_full_threshold: 0.1,
            steal_ratio_threshold: 0.1,
            dirty_headroom_min_bytes: 0,
            p99_commit_latency_us_max: Some(5_000),
            lag_high_records: Some(10_000),
        },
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
            tailer_lag_records: None,

            scheduler_gap_us: None,

            wake_to_run_p99_us: None,
        },
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect("control-plane startup gate");
    assert_eq!(
        decision.transport_dispatch_binding.transport_profile_id(),
        "custom.v1"
    );
    assert!(decision.maintenance_role.is_none());
    assert!(!decision.background_io_cgroup_applied);
    assert!(!decision.background_io_cgroup_unavailable);
}

#[test]
fn startup_runtime_artifact_directory_missing_cert_state_reason_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];

    let decision = run_runtime_startup_with_cert_artifact_dir(&cert_paths)
        .expect("startup should complete for non-certified run");
    assert!(decision
        .cert_evaluation
        .reasons
        .iter()
        .any(|reason| reason == "NOT_CERTIFIED_ARTIFACT_MISSING_cert_state"));
}

#[test]
fn startup_runtime_artifact_directory_present_cert_state_clears_missing_reason_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("cert_state.json"),
        serde_json::to_vec(&serde_json::json!({
            "cert_state": "non_certified",
            "reasons": []
        }))
        .expect("encode cert_state"),
    )
    .expect("write cert_state");
    let cert_paths = [tmp.path()];

    let decision = run_runtime_startup_with_cert_artifact_dir(&cert_paths)
        .expect("startup should complete for non-certified run");
    assert!(!decision
        .cert_evaluation
        .reasons
        .iter()
        .any(|reason| reason == "NOT_CERTIFIED_ARTIFACT_MISSING_cert_state"));
    assert!(decision
        .cert_evaluation
        .reasons
        .iter()
        .any(|reason| reason == "NOT_CERTIFIED_ARTIFACT_MISSING_cert_claim_scope"));
}

#[test]
fn startup_control_plane_runtime_gate_rejects_missing_tier_roots_when_required_expected() {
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
    let redundancy_allowlist = redundancy_signer_allowlist();
    let redundancy_signature = redundancy_status_signature(
        &redundancy_allowlist,
        &members,
        RedundancySignatureInput {
            venue: "EXAMPLE",
            surface: Some("market"),
            observed_at_ns: 100,
            lease_expires_ns: 200,
            now_ns: 150,
            epoch: 3,
            redundancy_min_edges: 2,
        },
    );
    let partition_keys = vec![
        "node-a/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .to_string(),
    ];
    let mut startup_validation = startup_validation(&partition_keys);
    startup_validation.tier_root_raw_candidate_must_differ = true;

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation,
        startup_recovery: startup_recovery(),
        control_plane: StartupControlPlaneBindingInput {
            local_node_id: "node-a",
            redundancy_min_edges: 2,
            redundancy_members: &members,
            redundancy_status_epoch: 3,
            redundancy_status_authenticated: true,
            redundancy_status_authorized: true,
            redundancy_status_evidence: RedundancyStatusEvidence {
                venue: "EXAMPLE",
                surface: Some("market"),
                expected_venue: "EXAMPLE",
                expected_surface: Some("market"),
                observed_at_ns: 100,
                lease_expires_ns: 200,
                now_ns: 150,
                signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
                signature_ed25519: &redundancy_signature,
                signer_allowlist: &redundancy_allowlist,
            },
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
        scheduler_thresholds: SchedulerThresholds {
            cpu_pressure_some_avg10_threshold: 0.5,
            cpu_pressure_full_avg10_threshold: 0.2,
            io_pressure_some_avg10_threshold: 0.5,
            io_pressure_full_avg10_threshold: 0.2,
            cpu_throttle_ratio_full_threshold: 0.1,
            steal_ratio_threshold: 0.1,
            dirty_headroom_min_bytes: 0,
            p99_commit_latency_us_max: Some(5_000),
            lag_high_records: Some(10_000),
        },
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
            tailer_lag_records: None,
            scheduler_gap_us: None,
            wake_to_run_p99_us: None,
        },
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("required tier-root policy must fail closed when roots are omitted");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("dcq_root_raw"));
}

#[cfg(target_os = "linux")]
#[test]
fn startup_control_plane_runtime_gate_rejects_certified_linux_missing_seccomp_path_expected() {
    let partition_keys = vec![
        "node-a/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .to_string(),
    ];
    let mut validation = startup_validation(&partition_keys);
    validation.append_seccomp_filter_installed_verified = false;
    validation.append_seccomp_filter_auto_install_attempt = false;
    validation.append_seccomp_filter_install_verifier = None;

    let err = run_certified_linux_startup_with_validation(validation)
        .expect_err("certified linux startup must fail without seccomp install+verify path");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("seccomp"));
}

#[cfg(target_os = "linux")]
#[test]
fn startup_control_plane_runtime_gate_certified_linux_seccomp_hook_true_expected() {
    let partition_keys = vec![
        "node-a/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .to_string(),
    ];
    let mut validation = startup_validation(&partition_keys);
    validation.append_seccomp_filter_installed_verified = false;
    validation.append_seccomp_filter_auto_install_attempt = true;
    validation.append_seccomp_filter_install_verifier = Some(seccomp_install_hook_verified);

    let err = run_certified_linux_startup_with_validation(validation)
        .expect_err("startup should proceed past seccomp gate and fail on missing cert profile");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("cert_profile"));
    assert!(!err.to_string().contains("seccomp"));
}

#[cfg(target_os = "linux")]
#[test]
fn startup_control_plane_runtime_gate_certified_linux_seccomp_hook_false_expected() {
    let partition_keys = vec![
        "node-a/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .to_string(),
    ];
    let mut validation = startup_validation(&partition_keys);
    validation.append_seccomp_filter_installed_verified = false;
    validation.append_seccomp_filter_auto_install_attempt = true;
    validation.append_seccomp_filter_install_verifier = Some(seccomp_install_hook_not_verified);

    let err = run_certified_linux_startup_with_validation(validation)
        .expect_err("certified linux startup must fail when seccomp hook does not verify");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert!(err.to_string().contains("seccomp"));
}

#[test]
fn startup_control_plane_runtime_gate_rejects_missing_transport_capability_floor_expected() {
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
    let mut edge = capabilities("custom.v1");
    edge.required_capabilities = vec![
        "at_least_once_redelivery".to_string(),
        "auth_principal_binding".to_string(),
        "publish_headers".to_string(),
        "stream_full_backpressure".to_string(),
    ];
    edge.supported_capabilities = vec![
        "at_least_once_redelivery".to_string(),
        "auth_principal_binding".to_string(),
        "publish_headers".to_string(),
        "stream_full_backpressure".to_string(),
        "transport_ack_only".to_string(),
    ];
    let manifest = transport_manifest(&edge);
    let digest =
        dcq::transport_capability_manifest_digest_sha256(&manifest).expect("manifest digest");
    edge.transport_capability_digest = digest.clone();
    let mut agg = edge.clone();
    agg.transport_capability_digest = digest;

    let redundancy_allowlist = redundancy_signer_allowlist();
    let redundancy_signature = redundancy_status_signature(
        &redundancy_allowlist,
        &members,
        RedundancySignatureInput {
            venue: "EXAMPLE",
            surface: Some("market"),
            observed_at_ns: 100,
            lease_expires_ns: 200,
            now_ns: 150,
            epoch: 3,
            redundancy_min_edges: 2,
        },
    );
    let partition_keys = vec![
        "node-a/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .to_string(),
    ];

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
            redundancy_status_evidence: RedundancyStatusEvidence {
                venue: "EXAMPLE",
                surface: Some("market"),
                expected_venue: "EXAMPLE",
                expected_surface: Some("market"),
                observed_at_ns: 100,
                lease_expires_ns: 200,
                now_ns: 150,
                signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
                signature_ed25519: &redundancy_signature,
                signer_allowlist: &redundancy_allowlist,
            },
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
        scheduler_thresholds: SchedulerThresholds {
            cpu_pressure_some_avg10_threshold: 0.5,
            cpu_pressure_full_avg10_threshold: 0.2,
            io_pressure_some_avg10_threshold: 0.5,
            io_pressure_full_avg10_threshold: 0.2,
            cpu_throttle_ratio_full_threshold: 0.1,
            steal_ratio_threshold: 0.1,
            dirty_headroom_min_bytes: 0,
            p99_commit_latency_us_max: Some(5_000),
            lag_high_records: Some(10_000),
        },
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
            tailer_lag_records: None,

            scheduler_gap_us: None,

            wake_to_run_p99_us: None,
        },
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("missing transport capability floor must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn startup_control_plane_runtime_gate_rejects_fastqueue_capacity_header_mismatch_expected() {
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
    let redundancy_allowlist = redundancy_signer_allowlist();
    let redundancy_signature = redundancy_status_signature(
        &redundancy_allowlist,
        &members,
        RedundancySignatureInput {
            venue: "EXAMPLE",
            surface: Some("market"),
            observed_at_ns: 100,
            lease_expires_ns: 200,
            now_ns: 150,
            epoch: 3,
            redundancy_min_edges: 2,
        },
    );
    let partition_keys = vec![
        "node-a/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .to_string(),
    ];
    let mut startup_validation = startup_validation(&partition_keys);
    startup_validation.fastqueue_capacity_bytes = Some((1 << 20) - 1);
    startup_validation.fastqueue_queue_bytes_header = Some(1 << 20);

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation,
        startup_recovery: startup_recovery(),
        control_plane: StartupControlPlaneBindingInput {
            local_node_id: "node-a",
            redundancy_min_edges: 2,
            redundancy_members: &members,
            redundancy_status_epoch: 3,
            redundancy_status_authenticated: true,
            redundancy_status_authorized: true,
            redundancy_status_evidence: RedundancyStatusEvidence {
                venue: "EXAMPLE",
                surface: Some("market"),
                expected_venue: "EXAMPLE",
                expected_surface: Some("market"),
                observed_at_ns: 100,
                lease_expires_ns: 200,
                now_ns: 150,
                signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
                signature_ed25519: &redundancy_signature,
                signer_allowlist: &redundancy_allowlist,
            },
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
        scheduler_thresholds: SchedulerThresholds {
            cpu_pressure_some_avg10_threshold: 0.5,
            cpu_pressure_full_avg10_threshold: 0.2,
            io_pressure_some_avg10_threshold: 0.5,
            io_pressure_full_avg10_threshold: 0.2,
            cpu_throttle_ratio_full_threshold: 0.1,
            steal_ratio_threshold: 0.1,
            dirty_headroom_min_bytes: 0,
            p99_commit_latency_us_max: Some(5_000),
            lag_high_records: Some(10_000),
        },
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
            tailer_lag_records: None,

            scheduler_gap_us: None,

            wake_to_run_p99_us: None,
        },
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .expect_err("FastQueue capacity/header mismatch must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
