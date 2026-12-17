use super::*;

#[test]
fn runtime_drift_tick_prune_gate_dcq_requires_replay_index_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let ledger_path = tmp.path().join("ledger.log");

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
        cert_replay_index_ready: false,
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
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: Some(RuntimePruneGateInput {
            dcq_enabled: true,
            replay_index_available: false,
            replay_index: None,
            downstream_record_seq: None,
            candidate_segment_terminal_seq: None,
            raw_segment_terminal_seq: None,
            raw_disposition_seq_next: None,
            quarantine_prune_attempted: false,
            pruner_batch_attempted: false,
            pruner_transition_count: 0,
            metadata_barrier_enabled: false,
            metadata_barrier_only: false,
            directory_ops_outside_header_barrier: false,
            disk_budget_hard_stop_required: false,
            retention_relaxed: false,
            ledger_path: &ledger_path,
            lineage: sample_lineage(),
        }),
    })
    .expect_err("dcq prune authority must fail closed without replay index");

    assert!(matches!(err, DcqError::FailClosed(_)));
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(record.reason, IncidentLedgerReason::UnsafeReclamation);
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert!(!record.invalid_segment);
    assert!(record.detail.contains("PRUNE_GATE_SOURCE_RESOLUTION"));
}

#[test]
fn runtime_drift_tick_prune_gate_acceptance_cursor_bound_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let ledger_path = tmp.path().join("ledger.log");

    let mut index = HashMap::new();
    index.insert(
        100u64,
        ReplayCandidateIndexEntry {
            entry_version: 1,
            file_id: 100,
            segment_gen: 0,
            segment_id: 100,
            candidate_seq_start: 0,
            candidate_seq_end: 10,
            replay_seq_end: 10,
            sealed_end_bytes: 8192,
            created_ns: 1,
            finalized_ns: 2,
            flags: 1,
        },
    );
    index.insert(
        200u64,
        ReplayCandidateIndexEntry {
            entry_version: 1,
            file_id: 200,
            segment_gen: 0,
            segment_id: 200,
            candidate_seq_start: 10,
            candidate_seq_end: 20,
            replay_seq_end: 20,
            sealed_end_bytes: 16384,
            created_ns: 3,
            finalized_ns: 4,
            flags: 1,
        },
    );

    let decision = run_runtime_drift_tick(RuntimeDriftTickInput {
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
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: Some(RuntimePruneGateInput {
            dcq_enabled: true,
            replay_index_available: true,
            replay_index: Some(&index),
            downstream_record_seq: Some(12),
            candidate_segment_terminal_seq: Some(10),
            raw_segment_terminal_seq: None,
            raw_disposition_seq_next: None,
            quarantine_prune_attempted: false,
            pruner_batch_attempted: false,
            pruner_transition_count: 0,
            metadata_barrier_enabled: false,
            metadata_barrier_only: false,
            directory_ops_outside_header_barrier: false,
            disk_budget_hard_stop_required: false,
            retention_relaxed: false,
            ledger_path: &ledger_path,
            lineage: sample_lineage(),
        }),
    })
    .expect("runtime drift tick with prune gate");

    let prune = decision.prune_decision.expect("prune decision");
    assert_eq!(prune.source, PruneEligibilitySource::ReplayCandidateIndex);
    assert_eq!(prune.eligible_segment_ids, vec![100]);
    assert!(
        prune
            .candidate_decision
            .expect("candidate decision")
            .eligible
    );
}

#[test]
fn runtime_drift_tick_prune_gate_pruner_batch_policy_violation_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let ledger_path = tmp.path().join("ledger.log");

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
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: Some(RuntimePruneGateInput {
            dcq_enabled: false,
            replay_index_available: false,
            replay_index: None,
            downstream_record_seq: None,
            candidate_segment_terminal_seq: None,
            raw_segment_terminal_seq: None,
            raw_disposition_seq_next: None,
            quarantine_prune_attempted: false,
            pruner_batch_attempted: true,
            pruner_transition_count: 1,
            metadata_barrier_enabled: true,
            metadata_barrier_only: false,
            directory_ops_outside_header_barrier: false,
            disk_budget_hard_stop_required: false,
            retention_relaxed: false,
            ledger_path: &ledger_path,
            lineage: sample_lineage(),
        }),
    })
    .expect_err("runtime prune gate must enforce metadata-barrier-only pruner batches");

    assert!(matches!(err, DcqError::FailClosed(_)));
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(record.reason, IncidentLedgerReason::UnsafeReclamation);
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert!(!record.invalid_segment);
    assert!(record.detail.contains("PRUNE_GATE_PRUNER_BATCH_POLICY"));
}

#[test]
fn runtime_drift_tick_prune_gate_disk_budget_relaxation_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let ledger_path = tmp.path().join("ledger.log");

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
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: Some(RuntimePruneGateInput {
            dcq_enabled: false,
            replay_index_available: false,
            replay_index: None,
            downstream_record_seq: None,
            candidate_segment_terminal_seq: None,
            raw_segment_terminal_seq: None,
            raw_disposition_seq_next: None,
            quarantine_prune_attempted: false,
            pruner_batch_attempted: false,
            pruner_transition_count: 0,
            metadata_barrier_enabled: false,
            metadata_barrier_only: false,
            directory_ops_outside_header_barrier: false,
            disk_budget_hard_stop_required: true,
            retention_relaxed: true,
            ledger_path: &ledger_path,
            lineage: sample_lineage(),
        }),
    })
    .expect_err("runtime prune gate must hard-stop on retention relaxation under disk emergency");

    assert!(matches!(err, DcqError::HardStop(_)));
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(record.reason, IncidentLedgerReason::RetentionFloorBreach);
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert!(!record.invalid_segment);
    assert!(record.detail.contains("PRUNE_GATE_DISK_BUDGET_POLICY"));
}
