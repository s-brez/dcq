use super::*;

#[test]
fn runtime_startup_recovery_audit_counts_hint_conflicts_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let metrics = runtime_gate_metrics_registry();
    let hint_conflicts_before = metrics
        .counter_value("dcq_recovery_hint_conflicts_total")
        .expect("hint conflicts before");
    let degraded_hints_before = metrics
        .counter_value("dcq_recovery_hints_degraded_total")
        .expect("degraded hints before");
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
    let partition_dir = prepare_partition_with_invalid_replay_index_hint(tmp.path());
    let partition_dirs = [partition_dir.as_path()];
    let startup_recovery = RuntimeStartupRecoveryInput {
        partition_dirs: &partition_dirs,
        scan_config: RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..RecoveryScanConfig::default()
        },
    };

    let decision = run_runtime_startup(RuntimeStartupInput {
        startup_validation: startup_validation(&keys),
        startup_recovery,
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
    assert_eq!(decision.startup_recovery_audit.hint_conflicts_total, 1);
    assert_eq!(decision.startup_recovery_audit.degraded_hints_total, 0);
    let hint_conflicts_after = metrics
        .counter_value("dcq_recovery_hint_conflicts_total")
        .expect("hint conflicts after");
    let degraded_hints_after = metrics
        .counter_value("dcq_recovery_hints_degraded_total")
        .expect("degraded hints after");
    assert!(hint_conflicts_after >= hint_conflicts_before.saturating_add(1));
    assert!(degraded_hints_after >= degraded_hints_before);

    let ledger_entries = read_ledger_entries(&tmp.path().join("ledger.log")).expect("ledger");
    assert_eq!(ledger_entries.len(), 1);
    let decoded = decode_incident_ledger_entry(&ledger_entries[0]).expect("decode");
    assert_eq!(decoded.reason, IncidentLedgerReason::RecoveryHintAudit);
    assert_eq!(
        decoded.response_class,
        FailureResponseClass::EventOnlyRecover
    );
    assert!(decoded.detail.contains("startup_recovery_audit"));
}

#[test]
fn runtime_startup_recovery_audit_counts_publication_hint_conflicts_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let metrics = runtime_gate_metrics_registry();
    let hint_conflicts_before = metrics
        .counter_value("dcq_recovery_hint_conflicts_total")
        .expect("hint conflicts before");
    let degraded_hints_before = metrics
        .counter_value("dcq_recovery_hints_degraded_total")
        .expect("degraded hints before");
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
    let partition_dir = prepare_partition_with_publication_cache_hint_conflict(tmp.path());
    let partition_dirs = [partition_dir.as_path()];
    let startup_recovery = RuntimeStartupRecoveryInput {
        partition_dirs: &partition_dirs,
        scan_config: RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..RecoveryScanConfig::default()
        },
    };

    let decision = run_runtime_startup(RuntimeStartupInput {
        startup_validation: startup_validation(&keys),
        startup_recovery,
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
    assert_eq!(decision.startup_recovery_audit.hint_conflicts_total, 1);
    assert_eq!(decision.startup_recovery_audit.degraded_hints_total, 0);
    let hint_conflicts_after = metrics
        .counter_value("dcq_recovery_hint_conflicts_total")
        .expect("hint conflicts after");
    let degraded_hints_after = metrics
        .counter_value("dcq_recovery_hints_degraded_total")
        .expect("degraded hints after");
    assert!(hint_conflicts_after >= hint_conflicts_before.saturating_add(1));
    assert!(degraded_hints_after >= degraded_hints_before);

    let ledger_entries = read_ledger_entries(&tmp.path().join("ledger.log")).expect("ledger");
    assert_eq!(ledger_entries.len(), 1);
    let decoded = decode_incident_ledger_entry(&ledger_entries[0]).expect("decode");
    assert_eq!(decoded.reason, IncidentLedgerReason::RecoveryHintAudit);
    assert_eq!(
        decoded.response_class,
        FailureResponseClass::EventOnlyRecover
    );
    assert!(decoded.detail.contains("startup_recovery_audit"));
}

#[test]
fn runtime_startup_recovery_audit_uses_partition_ledger_when_cert_paths_empty_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths: [&Path; 0] = [];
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
    let partition_dir = prepare_partition_with_invalid_replay_index_hint(tmp.path());
    let partition_dirs = [partition_dir.as_path()];
    let startup_recovery = RuntimeStartupRecoveryInput {
        partition_dirs: &partition_dirs,
        scan_config: RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..RecoveryScanConfig::default()
        },
    };

    let decision = run_runtime_startup(RuntimeStartupInput {
        startup_validation: startup_validation(&keys),
        startup_recovery,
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
    .expect("startup with empty cert_paths");
    assert_eq!(decision.startup_recovery_audit.hint_conflicts_total, 1);

    let ledger_entries = read_ledger_entries(&partition_dir.join("ledger.log")).expect("ledger");
    assert_eq!(ledger_entries.len(), 1);
    let decoded = decode_incident_ledger_entry(&ledger_entries[0]).expect("decode");
    assert_eq!(decoded.reason, IncidentLedgerReason::RecoveryHintAudit);
    assert_eq!(
        decoded.response_class,
        FailureResponseClass::EventOnlyRecover
    );
    assert!(decoded.detail.contains("startup_recovery_audit"));
}

#[test]
fn runtime_startup_recovery_audit_consumes_scrub_ledger_expected() {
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
    let partition_dir = prepare_partition_with_invalid_replay_index_hint(tmp.path());
    let recovered = recover_partition(
        &partition_dir,
        RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..RecoveryScanConfig::default()
        },
    )
    .expect("recover partition for scrub ledger entry");
    let segment = recovered.first().expect("recovered segment");
    append_scrub_ledger_entry(
        &partition_dir.join("scrub_ledger.log"),
        ScrubLedgerEntry {
            segment_id: segment.segment_id,
            segment_gen: segment.segment_id & 0xffff,
            bytes_committed: segment.result.committed_end_bytes,
            scrub_completed_ns: 10,
        },
    )
    .expect("append scrub ledger entry");
    let partition_dirs = [partition_dir.as_path()];
    let startup_recovery = RuntimeStartupRecoveryInput {
        partition_dirs: &partition_dirs,
        scan_config: RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..RecoveryScanConfig::default()
        },
    };

    let decision = run_runtime_startup(RuntimeStartupInput {
        startup_validation: startup_validation(&keys),
        startup_recovery,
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

    assert_eq!(decision.startup_recovery_audit.hint_conflicts_total, 1);
    assert_eq!(decision.startup_recovery_audit.scrub_backlog_bytes_total, 0);
    assert_eq!(
        decision
            .startup_recovery_audit
            .scrub_unscrubbed_segments_total,
        0
    );
    assert_eq!(
        decision
            .startup_recovery_audit
            .scrub_startup_paused_partitions_total,
        0
    );
}

#[test]
fn runtime_startup_recovery_scrub_backlog_infeasible_hard_stop_expected() {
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
    let profile = scrub_startup_policy_profile(1, 1, false);
    let partition_dir = prepare_partition_with_invalid_replay_index_hint(tmp.path());
    let partition_dirs = [partition_dir.as_path()];
    let startup_recovery = RuntimeStartupRecoveryInput {
        partition_dirs: &partition_dirs,
        scan_config: RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..RecoveryScanConfig::default()
        },
    };

    let err = run_runtime_startup(RuntimeStartupInput {
        startup_validation: startup_validation(&keys),
        startup_recovery,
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
    .expect_err("startup must hard-stop when scrub backlog is infeasible");
    assert!(matches!(
        err,
        DcqError::HardStop(reason) if reason.contains("startup scrub backlog")
    ));

    let ledger_entries = read_ledger_entries(&tmp.path().join("ledger.log")).expect("ledger");
    assert!(!ledger_entries.is_empty());
    let mut saw_recovery_audit_incident = false;
    let mut saw_hard_stop_incident = false;
    for payload in ledger_entries {
        let decoded = decode_incident_ledger_entry(&payload).expect("decode");
        if decoded.detail.contains("startup_recovery_hard_stop") {
            assert_eq!(decoded.reason, IncidentLedgerReason::ValidationFailure);
            saw_hard_stop_incident = true;
        } else if decoded.detail.contains("startup_recovery_audit") {
            assert_eq!(decoded.reason, IncidentLedgerReason::RecoveryHintAudit);
            saw_recovery_audit_incident = true;
        } else {
            panic!(
                "unexpected startup recovery incident detail: {}",
                decoded.detail
            );
        }
    }
    assert!(saw_recovery_audit_incident);
    assert!(saw_hard_stop_incident);
}

#[test]
fn runtime_startup_replay_only_successor_repeated_lifecycle_preserves_cursors_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = prepare_partition_with_replay_only_successor(tmp.path());
    let dirs = [partition_dir.as_path()];
    for _ in 0..2 {
        let controller = started_replay_admitted_lifecycle_controller_with_recovery(
            &tmp,
            RuntimeStartupRecoveryInput {
                partition_dirs: &dirs,
                scan_config: RecoveryScanConfig::default(),
            },
        );
        drop(controller);
        let recovered = recover_partition(&partition_dir, RecoveryScanConfig::default())
            .expect("recover after lifecycle restart");
        let head = recovered
            .iter()
            .max_by_key(|entry| entry.result.committed_group_id)
            .expect("committed successor");
        assert_eq!(head.result.committed_candidate_seq, 1);
        assert_eq!(head.result.candidate_disposition_seq_next, 1);
        assert_eq!(head.result.committed_replay_seq_next, 1);
        assert!(dcq::scan_partition_segments(&partition_dir)
            .expect("inventory")
            .iter()
            .all(|entry| entry.segment_state != dcq::SegmentState::CorruptChecksum));
    }
}
