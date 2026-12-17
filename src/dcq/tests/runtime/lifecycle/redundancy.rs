use super::*;

#[test]
fn runtime_drift_tick_redundancy_loss_hard_stop_records_ledger_expected() {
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
            fault_domain_id: "az1".to_string(),
            live: true,
        },
    ];

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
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
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 101,
        redundancy_status: Some(RuntimeRedundancyStatusInput {
            local_node_id: "node-a",
            redundancy_min_edges: 2,
            redundancy_members: &members,
            redundancy_status_epoch: 7,
            last_applied_epoch: 6,
            attestation_authenticated: true,
            attestation_authorized: true,
            attestation_evidence: signed_redundancy_status_evidence(&members, 7),
            ledger_path: &ledger_path,
            lineage: RuntimeTransportLineage {
                node_id: "node-a",
                subject: "md.EXAMPLE.market",
                payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            },
        }),
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("runtime redundancy loss must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(record.reason, IncidentLedgerReason::ValidationFailure);
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert!(!record.invalid_segment);
    assert!(record.detail.contains("REDUNDANCY_RUNTIME_GATE_FAILED"));
}

#[test]
fn runtime_drift_tick_redundancy_epoch_regression_fail_closed_expected() {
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

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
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
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 101,
        redundancy_status: Some(RuntimeRedundancyStatusInput {
            local_node_id: "node-a",
            redundancy_min_edges: 2,
            redundancy_members: &members,
            redundancy_status_epoch: 4,
            last_applied_epoch: 5,
            attestation_authenticated: true,
            attestation_authorized: true,
            attestation_evidence: signed_redundancy_status_evidence(&members, 4),
            ledger_path: &ledger_path,
            lineage: RuntimeTransportLineage {
                node_id: "node-a",
                subject: "md.EXAMPLE.market",
                payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            },
        }),
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("runtime redundancy epoch regression must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(record.reason, IncidentLedgerReason::ValidationFailure);
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert!(!record.invalid_segment);
    assert!(record
        .detail
        .contains("redundancy status epoch regressed at runtime"));
}

#[test]
fn runtime_drift_tick_redundancy_unauthenticated_fail_closed_records_ledger_expected() {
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

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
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
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 101,
        redundancy_status: Some(RuntimeRedundancyStatusInput {
            local_node_id: "node-a",
            redundancy_min_edges: 2,
            redundancy_members: &members,
            redundancy_status_epoch: 6,
            last_applied_epoch: 5,
            attestation_authenticated: false,
            attestation_authorized: true,
            attestation_evidence: signed_redundancy_status_evidence(&members, 6),
            ledger_path: &ledger_path,
            lineage: RuntimeTransportLineage {
                node_id: "node-a",
                subject: "md.EXAMPLE.market",
                payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            },
        }),
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("runtime redundancy unauthenticated input must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(record.reason, IncidentLedgerReason::ValidationFailure);
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert!(!record.invalid_segment);
    assert!(record
        .detail
        .contains("redundancy status channel must be authenticated at runtime"));
}

#[test]
fn runtime_drift_tick_redundancy_unauthorized_fail_closed_records_ledger_expected() {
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

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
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
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 101,
        redundancy_status: Some(RuntimeRedundancyStatusInput {
            local_node_id: "node-a",
            redundancy_min_edges: 2,
            redundancy_members: &members,
            redundancy_status_epoch: 6,
            last_applied_epoch: 5,
            attestation_authenticated: true,
            attestation_authorized: false,
            attestation_evidence: signed_redundancy_status_evidence(&members, 6),
            ledger_path: &ledger_path,
            lineage: RuntimeTransportLineage {
                node_id: "node-a",
                subject: "md.EXAMPLE.market",
                payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            },
        }),
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("runtime redundancy unauthorized input must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(record.reason, IncidentLedgerReason::ValidationFailure);
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert!(!record.invalid_segment);
    assert!(record
        .detail
        .contains("redundancy status sender is not authorized at runtime"));
}

#[test]
fn runtime_no_bp_ingest_gate_records_ledger_before_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let err = run_runtime_no_bp_ingest_gate(RuntimeNoBpIngestInput {
        metrics: NoBpIngestMetrics {
            fastqueue_consumer_lag_bytes: 0,
            fastqueue_consumer_overwrite_lag_bytes: 0,
            fastqueue_ingest_bytes_per_sec: 0,
            fastqueue_ingest_bytes_total: 0,
            fastqueue_overwrite_events_total: 1,
            fastqueue_overwritten_bytes_total: 4096,
            fastqueue_invalid_size_total: 0,
            dcq_ingest_contract_violations_total: 0,
        },
        certified: true,
        lossless_required: false,
        lossless_before: true,
        ledger_path: &ledger_path,
        lineage: sample_lineage(),
    })
    .expect_err("certified no_bp overwrite must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(record.reason, IncidentLedgerReason::FastqueueOverwrite);
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert!(!record.invalid_segment);
    assert!(record.detail.contains("INGEST_NO_BP_DATA_LOSS"));
    assert!(record.detail.contains("fastqueue_overwrite_events_total=1"));
}

#[test]
fn runtime_bp_ingest_gate_records_ledger_before_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let err = run_runtime_bp_ingest_gate(RuntimeBpIngestInput {
        metrics: BpIngestMetrics {
            dcq_ingest_queue_occupancy_bytes: 128,
            dcq_ingest_backpressure_active: true,
            dcq_ingest_backpressure_block_us_total: 250,
            dcq_ingest_contract_violations_total: 1,
            dcq_ingest_bytes_total: 1024,
        },
        certified: false,
        lossless_required: true,
        lossless_before: true,
        ledger_path: &ledger_path,
        lineage: sample_lineage(),
    })
    .expect_err("lossless bp contract violation must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(
        record.reason,
        IncidentLedgerReason::IngestBackpressureContractViolation
    );
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert!(!record.invalid_segment);
    assert!(record.detail.contains("INGEST_BP_CONTRACT_VIOLATION"));
    assert!(record
        .detail
        .contains("dcq_ingest_contract_violations_total=1"));
}
