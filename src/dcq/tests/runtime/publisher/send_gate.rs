use super::*;

#[test]
fn runtime_publisher_send_gate_stalled_backoff_and_budget_expected() {
    let binding = sample_publish_binding(
        JetstreamPublishConfig {
            per_node_stream: true,
            dedup_enabled: true,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let decision = run_runtime_publisher_send_gate(RuntimePublisherSendInput {
        publish_binding: &binding,
        source_kind: SourceKind::EdgeNormalized,
        trusted_normalization_profile_id_from_tuning_lock: Some(
            "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        full_structural_validation_performed: false,
        payload_bounds_validated: true,
        committed_block_crc_validated: true,
        msg_id_recomputed: true,
        replay_seq: 42,
        msg_id_header: sample_msg_id(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        ledger_path: publisher_runtime_ledger_path(),
        lineage: sample_lineage(),
        acceptance_cursor_advanced: false,
        unchanged_attempts: 2,
        stream_identity_hash: &[0x11; 16],
        last_attempt_ns: 1_000_000_000,
        now_ns: 1_500_000_000,
        replay_min_interval_s: 1,
        replay_max_interval_s: 8,
        replay_max_records_per_sec: 100,
        replay_read_budget_bytes_per_sec: 1024,
        emitted_records_in_window: 100,
        emitted_bytes_in_window: 1024,
    })
    .expect("runtime publisher send gate");

    assert_eq!(
        decision.headers.nats_msg_id.as_deref(),
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );
    let replay_backoff = decision.replay_backoff.expect("backoff decision");
    assert!(!replay_backoff.attempt_allowed);
    assert!(decision.replay_budget_exhausted.expect("budget exhausted"));
    assert!(!decision.send_permitted);
    assert!(decision.replay_wait_applied);
    assert_eq!(
        decision.validation_mode,
        RuntimePublisherValidationMode::TrustedEdgeNormalizedFastPath
    );
}

#[test]
fn runtime_publisher_send_gate_untrusted_kernel_requires_full_validation_expected() {
    let binding = sample_publish_binding(
        JetstreamPublishConfig {
            per_node_stream: true,
            dedup_enabled: true,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let err = run_runtime_publisher_send_gate(RuntimePublisherSendInput {
        publish_binding: &binding,
        source_kind: SourceKind::EdgeNormalized,
        trusted_normalization_profile_id_from_tuning_lock: Some(
            "nv2-cccccccccccccccccccccccccccccccc",
        ),
        full_structural_validation_performed: false,
        payload_bounds_validated: true,
        committed_block_crc_validated: true,
        msg_id_recomputed: true,
        replay_seq: 42,
        msg_id_header: sample_msg_id(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        ledger_path: publisher_runtime_ledger_path(),
        lineage: sample_lineage(),
        acceptance_cursor_advanced: true,
        unchanged_attempts: 0,
        stream_identity_hash: &[0x11; 16],
        last_attempt_ns: 0,
        now_ns: 0,
        replay_min_interval_s: 1,
        replay_max_interval_s: 8,
        replay_max_records_per_sec: 100,
        replay_read_budget_bytes_per_sec: 1024,
        emitted_records_in_window: 0,
        emitted_bytes_in_window: 0,
    })
    .expect_err("untrusted kernel identity must require full structural validation");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_lifecycle_controller_publisher_send_gate_wired_expected() {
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
    let mut controller = RuntimeLifecycleController::new(0);
    controller
        .startup(RuntimeStartupInput {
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
        .expect("normalize committed");
    let mut coalescer = runtime_replay_admission_coalescer();
    controller
        .record_replay_admission_commit(&mut coalescer, admit_terminal_range(0), 10, false)
        .expect("admit committed");
    let binding = sample_publish_binding(
        JetstreamPublishConfig {
            per_node_stream: false,
            dedup_enabled: false,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );

    let decision = controller
        .publisher_send_gate(
            RuntimePublisherSendInput {
                publish_binding: &binding,
                source_kind: SourceKind::EdgeNormalized,
                trusted_normalization_profile_id_from_tuning_lock: Some(
                    "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                full_structural_validation_performed: false,
                payload_bounds_validated: true,
                committed_block_crc_validated: true,
                msg_id_recomputed: true,
                replay_seq: 64,
                msg_id_header: sample_msg_id(
                    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                ),
                ledger_path: publisher_runtime_ledger_path(),
                lineage: sample_lineage(),
                acceptance_cursor_advanced: true,
                unchanged_attempts: 0,
                stream_identity_hash: &[0x22; 16],
                last_attempt_ns: 0,
                now_ns: 0,
                replay_min_interval_s: 1,
                replay_max_interval_s: 8,
                replay_max_records_per_sec: 10,
                replay_read_budget_bytes_per_sec: 2048,
                emitted_records_in_window: 0,
                emitted_bytes_in_window: 0,
            },
            publisher_tailer_io_ok(),
        )
        .expect("publisher send gate");
    assert!(decision.send_permitted);
    assert!(decision.replay_backoff.is_none());
    assert!(decision.replay_budget_exhausted.is_none());
    assert!(!decision.replay_wait_applied);
    assert!(decision.headers.nats_msg_id.is_none());
    assert_eq!(
        decision.validation_mode,
        RuntimePublisherValidationMode::TrustedEdgeNormalizedFastPath
    );
}
