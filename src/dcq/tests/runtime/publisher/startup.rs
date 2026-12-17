use super::*;

#[test]
fn runtime_startup_rejects_node_id_binding_mismatch_expected() {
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
            authenticated_publisher_node_id: "node-b",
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
    .expect_err("node-id mismatch must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_startup_jetstream_attestation_validation_called_expected() {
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
    let edge = capabilities("jetstream.v1");
    let agg = capabilities("jetstream.v1");
    let manifest = transport_manifest(&edge);
    let partition_keys = partition_keys();
    let attestation = dcq::JetstreamStreamConfigAttestation {
        stream_name: "FEED_MD_EXAMPLE_MARKET".to_string(),
        stream_config_version: 1,
        subjects: vec![
            "md.>".to_string(),
            "mdbe.>".to_string(),
            "mdctl.>".to_string(),
        ],
        retention_policy: "Limits".to_string(),
        discard_policy: "DiscardNew".to_string(),
        duplicate_window_s: 60,
        dedup_enabled: true,
        storage: "file".to_string(),
        replicas: 3,
        max_message_size_bytes: 1_048_576,
        max_bytes: -1,
        max_age_s: 0,
        observed_at_ns: 1_704_000_000_000_000_000,
        signer_key_id: "cp-prod-a".to_string(),
        signature_ed25519:
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                .to_string(),
    };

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
            configured_transport_profile_id: "jetstream.v1",
            adapter_transport_profile_id: "jetstream.v1",
            edge_capabilities: &edge,
            aggregator_capabilities: &agg,
        },
        transport: RuntimeTransportStartupInput {
            transport_capability_manifest: &manifest,
            authenticated_publisher_node_id: "node-a",
            jetstream: Some(RuntimeJetstreamStartupInput {
                publish_config: dcq::JetstreamPublishConfig {
                    per_node_stream: true,
                    dedup_enabled: true,
                    duplicate_window_s: 60,
                    discard_new: true,
                },
                attestation: &attestation,
                signer_allowlist: &std::collections::HashMap::new(),
                subjects: &attestation.subjects,
                retention_policy: attestation.retention_policy.as_str(),
                max_message_size_bytes: attestation.max_message_size_bytes,
                max_bytes: attestation.max_bytes,
                max_age_s: attestation.max_age_s,
            }),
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
    .expect_err("missing signer allowlist entry must fail-closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
