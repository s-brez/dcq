use super::*;

#[test]
fn runtime_lifecycle_controller_publisher_send_gate_enforces_tailer_io_policy_expected() {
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

    let err = controller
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
            RuntimePublisherTailerIoInput {
                hint_fd_provenance: observed_publisher_hint_fd_provenance(false, true),
                ..publisher_tailer_io_ok()
            },
        )
        .expect_err("publisher send gate must enforce tailer IO policy");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_lifecycle_controller_acceptance_cursor_gate_enforces_tailer_io_policy_expected() {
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
    let err = controller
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
                acceptance_cursor_log_path: None,
                previous_update: Some(&sample_update(100)),
                retained_replay_floor_seq: 0,
                replay_extent_seq: 1000,
                local_epoch: 1,
                contiguous_prefix_proof: Some(contiguous_prefix_proof(&update)),
                ownership_fence: Some(default_ownership_fence()),
            },
            RuntimePublisherTailerIoInput {
                ioprio_set_attempted: false,
                ..publisher_tailer_io_ok()
            },
        )
        .expect_err("acceptance_cursor gate must enforce tailer IO policy");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_lifecycle_controller_transport_pause_blocks_publisher_send_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut controller = started_replay_admitted_lifecycle_controller(&tmp);
    pause_transport_epoch_processing(&mut controller, &tmp);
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

    let err = controller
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
        .expect_err("publisher gate must pause while transport epoch renegotiation is active");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_lifecycle_controller_transport_pause_blocks_acceptance_cursor_gate_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut controller = started_replay_admitted_lifecycle_controller(&tmp);
    pause_transport_epoch_processing(&mut controller, &tmp);

    let update = sample_update(120);
    let subject = encode_acceptance_cursor_subject(
        &update.node_id,
        &update.subject,
        &update.payload_lineage_id,
        &update.normalization_profile_id,
    );
    let err = controller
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
                acceptance_cursor_log_path: None,
                previous_update: Some(&sample_update(100)),
                retained_replay_floor_seq: 0,
                replay_extent_seq: 1000,
                local_epoch: 1,
                contiguous_prefix_proof: Some(contiguous_prefix_proof(&update)),
                ownership_fence: Some(default_ownership_fence()),
            },
            publisher_tailer_io_ok(),
        )
        .expect_err(
            "acceptance_cursor gate must pause while transport epoch renegotiation is active",
        );
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_lifecycle_controller_replay_control_gate_requires_startup_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut controller = RuntimeLifecycleController::default();
    let err = controller
        .replay_control_gate(RuntimeReplayControlInput {
            ledger_path: &tmp.path().join("ledger.log"),
            lineage: sample_lineage(),
            active_replay_control_epoch: 99,
            candidate_replay_control_epoch: 1,
            ownership_fence: Some(default_ownership_fence()),
        })
        .expect_err("replay-control gate must require startup");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_lifecycle_controller_replay_control_gate_rejects_stale_owner_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("replay-control-ledger.log");
    let mut controller = started_replay_admitted_lifecycle_controller(&tmp);
    assert_eq!(controller.active_replay_control_epoch(), 0);

    let decision = controller
        .replay_control_gate(RuntimeReplayControlInput {
            ledger_path: &ledger_path,
            lineage: sample_lineage(),
            active_replay_control_epoch: 99,
            candidate_replay_control_epoch: 1,
            ownership_fence: Some(RuntimeOwnershipFenceInput {
                active_owner_id: "owner-b",
                active_owner_epoch: 9,
                candidate_owner_id: "owner-a",
                candidate_owner_epoch: 9,
            }),
        })
        .expect("replay-control gate");
    assert!(!decision.accepted);
    assert_eq!(decision.effective_replay_control_epoch, 0);
    assert_eq!(decision.reject_reason, Some("STALE_OWNER_FENCE"));
    assert_eq!(controller.active_replay_control_epoch(), 0);

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(record.reason, IncidentLedgerReason::ValidationFailure);
    assert_eq!(record.expected_seq, Some(0));
    assert_eq!(record.observed_seq, Some(1));
    assert!(record
        .detail
        .contains("REPLAY_CONTROL_REJECTED:STALE_OWNER_FENCE"));
}

#[test]
fn runtime_lifecycle_controller_replay_control_gate_updates_epoch_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("replay-control-ledger.log");
    let mut controller = started_replay_admitted_lifecycle_controller(&tmp);
    assert_eq!(controller.active_replay_control_epoch(), 0);

    let first = controller
        .replay_control_gate(RuntimeReplayControlInput {
            ledger_path: &ledger_path,
            lineage: sample_lineage(),
            active_replay_control_epoch: 99,
            candidate_replay_control_epoch: 3,
            ownership_fence: Some(RuntimeOwnershipFenceInput {
                active_owner_id: "owner-a",
                active_owner_epoch: 9,
                candidate_owner_id: "owner-a",
                candidate_owner_epoch: 9,
            }),
        })
        .expect("first replay-control gate");
    assert!(first.accepted);
    assert_eq!(first.effective_replay_control_epoch, 3);
    assert_eq!(first.reject_reason, None);
    assert_eq!(controller.active_replay_control_epoch(), 3);

    let second = controller
        .replay_control_gate(RuntimeReplayControlInput {
            ledger_path: &ledger_path,
            lineage: sample_lineage(),
            active_replay_control_epoch: 0,
            candidate_replay_control_epoch: 4,
            ownership_fence: Some(RuntimeOwnershipFenceInput {
                active_owner_id: "owner-a",
                active_owner_epoch: 9,
                candidate_owner_id: "owner-a",
                candidate_owner_epoch: 9,
            }),
        })
        .expect("second replay-control gate");
    assert!(second.accepted);
    assert_eq!(second.effective_replay_control_epoch, 4);
    assert_eq!(second.reject_reason, None);
    assert_eq!(controller.active_replay_control_epoch(), 4);
    assert!(!ledger_path.exists());
}
