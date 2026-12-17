use super::*;

#[test]
fn startup_control_plane_runtime_gate_rejects_profile_drift_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let ledger_path = tmp.path().join("ledger.log");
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
            configured_transport_profile_id: "jetstream.v1",
            adapter_transport_profile_id: "jetstream.v1",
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
    .expect_err("profile drift must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert_transport_startup_incident_ledger_entry(
        &ledger_path,
        "transport_capability_startup_mismatch",
        "startup_transport_degrade_closed_continue:",
        "degrade_closed_continue",
        "transport_ack",
        "continue_retry_recovery",
        "transport_authority_closed",
    );
}

#[test]
fn startup_control_plane_runtime_gate_transport_digest_mismatch_persists_incident_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let ledger_path = tmp.path().join("ledger.log");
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
    let mut agg = capabilities("custom.v1");
    agg.transport_capability_digest =
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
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
    .expect_err("transport digest mismatch must hard stop");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert_transport_startup_incident_ledger_entry(
        &ledger_path,
        "transport_capability_startup_mismatch",
        "startup_transport_degrade_closed_continue:",
        "degrade_closed_continue",
        "transport_ack",
        "continue_retry_recovery",
        "transport_authority_closed",
    );
}

#[test]
fn startup_control_plane_runtime_gate_rejects_startup_policy_violation_expected() {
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
    startup_validation.io_path_policy.direct_io_requested = true;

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
    .expect_err("startup policy violation must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
