use super::*;

#[test]
fn runtime_lifecycle_controller_ingest_gate_updates_lossless_state_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let mut controller = RuntimeLifecycleController::default();
    assert!(controller.lossless_capture());

    let first = controller
        .no_bp_ingest_gate(RuntimeNoBpIngestInput {
            metrics: NoBpIngestMetrics {
                fastqueue_consumer_lag_bytes: 0,
                fastqueue_consumer_overwrite_lag_bytes: 0,
                fastqueue_ingest_bytes_per_sec: 0,
                fastqueue_ingest_bytes_total: 0,
                fastqueue_overwrite_events_total: 1,
                fastqueue_overwritten_bytes_total: 64,
                fastqueue_invalid_size_total: 0,
                dcq_ingest_contract_violations_total: 0,
            },
            certified: false,
            lossless_required: false,
            lossless_before: true,
            ledger_path: &ledger_path,
            lineage: sample_lineage(),
        })
        .expect("non-certified no_bp data loss should degrade to non-lossless");
    assert!(first.data_loss_detected);
    assert!(!first.lossless_after);
    assert!(!controller.lossless_capture());

    let second = controller
        .bp_ingest_gate(RuntimeBpIngestInput {
            metrics: BpIngestMetrics::default(),
            certified: false,
            lossless_required: false,
            lossless_before: true,
            ledger_path: &ledger_path,
            lineage: sample_lineage(),
        })
        .expect("no bp violations");
    assert!(!second.data_loss_detected);
    assert!(!second.lossless_after);

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(record.reason, IncidentLedgerReason::FastqueueOverwrite);
}

#[test]
fn runtime_startup_writer_liveness_timeout_zero_fail_closed_expected() {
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
    validation.writer_liveness_timeout = Some(Duration::ZERO);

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
    .expect_err("zero writer_liveness_timeout must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_lifecycle_controller_writer_liveness_timeout_hard_stop_expected() {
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
    let partition_keys = partition_keys();
    let mut validation = startup_validation(&partition_keys);
    validation.writer_liveness_timeout = Some(Duration::from_millis(50));

    let mut controller = RuntimeLifecycleController::new(0);
    controller
        .startup(RuntimeStartupInput {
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
        .expect("startup");

    thread::sleep(Duration::from_millis(70));
    let err = controller
        .no_bp_ingest_gate(RuntimeNoBpIngestInput {
            metrics: NoBpIngestMetrics::default(),
            certified: false,
            lossless_required: false,
            lossless_before: true,
            ledger_path: &ledger_path,
            lineage: sample_lineage(),
        })
        .expect_err("writer liveness timeout must hard-stop runtime ingest gate");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert!(err.to_string().contains("writer_liveness_timeout"));
}

#[test]
fn runtime_lifecycle_controller_writer_liveness_progress_refresh_expected() {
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
    let partition_keys = partition_keys();
    let mut validation = startup_validation(&partition_keys);
    validation.writer_liveness_timeout = Some(Duration::from_millis(50));

    let mut controller = RuntimeLifecycleController::new(0);
    controller
        .startup(RuntimeStartupInput {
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
        .expect("startup");

    thread::sleep(Duration::from_millis(20));
    controller
        .record_raw_commit(
            &sample_identity(),
            SourceKind::RawCapture,
            true,
            &ledger_path,
        )
        .expect("commit progress refresh");
    thread::sleep(Duration::from_millis(20));

    let decision = controller
        .no_bp_ingest_gate(RuntimeNoBpIngestInput {
            metrics: NoBpIngestMetrics::default(),
            certified: false,
            lossless_required: false,
            lossless_before: true,
            ledger_path: &ledger_path,
            lineage: sample_lineage(),
        })
        .expect("fresh commit progress keeps liveness gate open");
    assert!(!decision.data_loss_detected);
}

#[test]
fn runtime_acceptance_cursor_gate_unauthorized_records_ledger_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let mut update = sample_update(120);
    update.signature_ed25519 = "AAAA".to_string();
    let subject = encode_acceptance_cursor_subject(
        &update.node_id,
        &update.subject,
        &update.payload_lineage_id,
        &update.normalization_profile_id,
    );
    let decision = run_runtime_acceptance_cursor_gate(RuntimeAcceptanceCursorInput {
        auth_config: &acceptance_cursor_auth_config(),
        acceptance_cursor_subject: &subject,
        candidate_update: &update,
        expected_identity: AcceptanceCursorIdentityTuple {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
        ledger_path: &ledger_path,
        acceptance_cursor_log_path: None,
        previous_update: None,
        retained_replay_floor_seq: 0,
        replay_extent_seq: 1000,
        local_epoch: 1,
        contiguous_prefix_proof: None,
        ownership_fence: None,
    })
    .expect("runtime acceptance_cursor gate");

    assert_eq!(
        decision.auth_decision,
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "SIGNATURE_INVALID",
            emit_gap_ledger: true
        }
    );
    assert!(decision.update_decision.is_none());
    assert!(decision.replay_start.is_none());
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(
        record.reason,
        IncidentLedgerReason::DownstreamAcceptanceCursorAuthorizationRejected
    );
    assert_eq!(record.recovery_state, IncidentRecoveryState::Ignored);
    assert_eq!(
        record.response_class,
        dcq::incident::FailureResponseClass::EventOnlyRecover
    );
    assert!(!record.invalid_segment);
}

#[test]
fn runtime_acceptance_cursor_gate_accepts_and_derives_replay_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let acceptance_cursor_log_path = tmp.path().join("acceptance_cursor.log");
    let previous = sample_update(100);
    let update = sample_update(120);
    let subject = encode_acceptance_cursor_subject(
        &update.node_id,
        &update.subject,
        &update.payload_lineage_id,
        &update.normalization_profile_id,
    );
    let decision = run_runtime_acceptance_cursor_gate(RuntimeAcceptanceCursorInput {
        auth_config: &acceptance_cursor_auth_config(),
        acceptance_cursor_subject: &subject,
        candidate_update: &update,
        expected_identity: AcceptanceCursorIdentityTuple {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
        ledger_path: &ledger_path,
        acceptance_cursor_log_path: Some(&acceptance_cursor_log_path),
        previous_update: Some(&previous),
        retained_replay_floor_seq: 0,
        replay_extent_seq: 1000,
        local_epoch: 1,
        contiguous_prefix_proof: None,
        ownership_fence: Some(default_ownership_fence()),
    })
    .expect("runtime acceptance_cursor gate");

    assert_eq!(decision.auth_decision, AcceptanceCursorAuthDecision::Accept);
    assert_eq!(
        decision.update_decision,
        Some(AcceptanceCursorUpdateDecision::Advance)
    );
    let replay_start = decision.replay_start.expect("replay start");
    assert_eq!(replay_start.replay_start_record_seq, 120);
    assert_eq!(replay_start.effective_downstream_epoch, 1);
    let persisted =
        read_acceptance_cursor_log(&acceptance_cursor_log_path).expect("acceptance cursor log");
    assert_eq!(persisted, vec![update]);
}

#[test]
fn runtime_acceptance_cursor_gate_accept_advance_requires_durable_log_path_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let previous = sample_update(100);
    let update = sample_update(120);
    let subject = encode_acceptance_cursor_subject(
        &update.node_id,
        &update.subject,
        &update.payload_lineage_id,
        &update.normalization_profile_id,
    );
    let err = run_runtime_acceptance_cursor_gate(RuntimeAcceptanceCursorInput {
        auth_config: &acceptance_cursor_auth_config(),
        acceptance_cursor_subject: &subject,
        candidate_update: &update,
        expected_identity: AcceptanceCursorIdentityTuple {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
        ledger_path: &ledger_path,
        acceptance_cursor_log_path: None,
        previous_update: Some(&previous),
        retained_replay_floor_seq: 0,
        replay_extent_seq: 1000,
        local_epoch: 1,
        contiguous_prefix_proof: None,
        ownership_fence: Some(default_ownership_fence()),
    })
    .expect_err("accepted updates require durable acceptance cursor log path");

    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_acceptance_cursor_gate_monotonic_reject_records_ledger_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let previous = sample_update(120);
    let candidate = sample_update(119);
    let subject = encode_acceptance_cursor_subject(
        &candidate.node_id,
        &candidate.subject,
        &candidate.payload_lineage_id,
        &candidate.normalization_profile_id,
    );
    let decision = run_runtime_acceptance_cursor_gate(RuntimeAcceptanceCursorInput {
        auth_config: &acceptance_cursor_auth_config(),
        acceptance_cursor_subject: &subject,
        candidate_update: &candidate,
        expected_identity: AcceptanceCursorIdentityTuple {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
        ledger_path: &ledger_path,
        acceptance_cursor_log_path: None,
        previous_update: Some(&previous),
        retained_replay_floor_seq: 0,
        replay_extent_seq: 1000,
        local_epoch: 1,
        contiguous_prefix_proof: Some(contiguous_prefix_proof(&candidate)),
        ownership_fence: Some(default_ownership_fence()),
    })
    .expect("runtime acceptance_cursor gate");

    assert_eq!(decision.auth_decision, AcceptanceCursorAuthDecision::Accept);
    assert_eq!(
        decision.update_decision,
        Some(AcceptanceCursorUpdateDecision::IgnoreInvalid {
            reason: "RECORD_SEQ_REGRESSION",
            emit_gap_ledger: true
        })
    );
    assert!(decision.replay_start.is_none());

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(
        record.reason,
        IncidentLedgerReason::DownstreamAcceptanceCursorMonotonicityViolation
    );
    assert_eq!(record.expected_seq, Some(120));
    assert_eq!(record.observed_seq, Some(119));
    assert_eq!(record.recovery_state, IncidentRecoveryState::Ignored);
    assert_eq!(
        record.response_class,
        dcq::incident::FailureResponseClass::EventOnlyRecover
    );
    assert!(record.detail.contains("RECORD_SEQ_REGRESSION"));
}

#[test]
fn runtime_acceptance_cursor_gate_below_floor_hard_stop_records_ledger_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let candidate = sample_update(119);
    let subject = encode_acceptance_cursor_subject(
        &candidate.node_id,
        &candidate.subject,
        &candidate.payload_lineage_id,
        &candidate.normalization_profile_id,
    );
    let err = run_runtime_acceptance_cursor_gate(RuntimeAcceptanceCursorInput {
        auth_config: &acceptance_cursor_auth_config(),
        acceptance_cursor_subject: &subject,
        candidate_update: &candidate,
        expected_identity: AcceptanceCursorIdentityTuple {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
        ledger_path: &ledger_path,
        acceptance_cursor_log_path: None,
        previous_update: Some(&sample_update(120)),
        retained_replay_floor_seq: 120,
        replay_extent_seq: 1000,
        local_epoch: 1,
        contiguous_prefix_proof: Some(contiguous_prefix_proof(&candidate)),
        ownership_fence: Some(default_ownership_fence()),
    })
    .expect_err("below-floor acceptance cursor must hard-stop after durable incident evidence");

    assert!(matches!(err, DcqError::HardStop(_)));
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(
        record.reason,
        IncidentLedgerReason::DownstreamAcceptanceCursorMonotonicityViolation
    );
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert_eq!(
        record.response_class,
        dcq::incident::FailureResponseClass::IsolateScopeHardStop
    );
    assert_eq!(record.expected_seq, Some(120));
    assert_eq!(record.observed_seq, Some(119));
    assert!(record.detail.contains("BELOW_REPLAY_FLOOR"));
}

#[test]
fn runtime_acceptance_cursor_gate_rejects_stale_owner_fence_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let mut update = sample_update(120);
    update.aggregator_lane_assignment_epoch = 6;
    sign_acceptance_cursor_update(&mut update, ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519)
        .expect("resign acceptance cursor");
    let subject = encode_acceptance_cursor_subject(
        &update.node_id,
        &update.subject,
        &update.payload_lineage_id,
        &update.normalization_profile_id,
    );
    let decision = run_runtime_acceptance_cursor_gate(RuntimeAcceptanceCursorInput {
        auth_config: &acceptance_cursor_auth_config(),
        acceptance_cursor_subject: &subject,
        candidate_update: &update,
        expected_identity: AcceptanceCursorIdentityTuple {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
        ledger_path: &ledger_path,
        acceptance_cursor_log_path: None,
        previous_update: Some(&sample_update(100)),
        retained_replay_floor_seq: 0,
        replay_extent_seq: 1000,
        local_epoch: 1,
        contiguous_prefix_proof: Some(contiguous_prefix_proof(&update)),
        ownership_fence: Some(RuntimeOwnershipFenceInput {
            active_owner_id: "aggregator-lane-assignment-token",
            active_owner_epoch: 7,
            candidate_owner_id: update.aggregator_lane_assignment_token_id.as_str(),
            candidate_owner_epoch: update.aggregator_lane_assignment_epoch,
        }),
    })
    .expect("runtime acceptance_cursor gate");

    assert_eq!(
        decision.auth_decision,
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "STALE_OWNER_FENCE",
            emit_gap_ledger: true
        }
    );
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(
        record.reason,
        IncidentLedgerReason::DownstreamAcceptanceCursorAuthorizationRejected
    );
    assert_eq!(record.recovery_state, IncidentRecoveryState::Ignored);
    assert_eq!(
        record.response_class,
        dcq::incident::FailureResponseClass::EventOnlyRecover
    );
    assert!(record.detail.contains("STALE_OWNER_FENCE"));
}
