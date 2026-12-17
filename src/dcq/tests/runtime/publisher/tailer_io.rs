use super::*;

#[test]
fn runtime_drift_tick_transport_epoch_timeout_records_ledger_expected() {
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
        transport_epoch: Some(RuntimeTransportEpochInput {
            negotiated_epoch: 3,
            observed_epoch: 4,
            retry_window_s: 30,
            elapsed_retry_s: 30,
            negotiation_converged: false,
            ledger_path: &ledger_path,
            lineage: RuntimeTransportLineage {
                node_id: "node-a",
                subject: "md.EXAMPLE.market",
                payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            },
        }),
        prune_gate: None,
    })
    .expect_err("expired epoch renegotiation must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(
        record.reason,
        IncidentLedgerReason::TransportCapabilityMismatch
    );
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert!(record
        .detail
        .contains("TRANSPORT_EPOCH_RENEGOTIATION_TIMEOUT"));
}

#[test]
fn runtime_drift_tick_transport_epoch_pause_records_ledger_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let ledger_path = tmp.path().join("ledger.log");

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
        transport_epoch: Some(RuntimeTransportEpochInput {
            negotiated_epoch: 3,
            observed_epoch: 4,
            retry_window_s: 30,
            elapsed_retry_s: 3,
            negotiation_converged: false,
            ledger_path: &ledger_path,
            lineage: RuntimeTransportLineage {
                node_id: "node-a",
                subject: "md.EXAMPLE.market",
                payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            },
        }),
        prune_gate: None,
    })
    .expect("epoch renegotiation pause should keep retry loop running");
    assert!(matches!(
        decision.transport_epoch_action,
        Some(TransportEpochAction::PauseRetry {
            target_epoch: 4,
            remaining_retry_window_s: 27
        })
    ));

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(
        record.reason,
        IncidentLedgerReason::TransportCapabilityRetryPaused
    );
    assert_eq!(
        record.response_class,
        FailureResponseClass::PauseProgressContinue
    );
    assert_eq!(record.closed_authority, ClosedAuthority::TransportAck);
    assert!(record
        .detail
        .contains("TRANSPORT_EPOCH_RENEGOTIATION_PAUSE"));
}

#[test]
fn runtime_publisher_tailer_io_gate_degraded_hints_expected() {
    #[cfg(unix)]
    let unsupported_errno = nix::libc::EINVAL;
    #[cfg(not(unix))]
    let unsupported_errno = 22;

    let metrics = runtime_gate_metrics_registry();
    let degraded_before = metrics
        .counter_value("dcq_recovery_hints_degraded_total")
        .expect("degraded hints counter before");
    let ioprio_before = metrics
        .counter_value("dcq_ioprio_failures_total")
        .expect("ioprio failures counter before");

    let decision = run_runtime_publisher_tailer_io_gate(RuntimePublisherTailerIoInput {
        hint_fd_provenance: observed_publisher_hint_fd_provenance(true, true),
        enforce_idle_ioprio: true,
        ioprio_set_attempted: true,
        requested_ioprio_class: PublisherIoPriorityClass::Idle,
        readahead_errno: Some(unsupported_errno),
        noreuse_errno: Some(unsupported_errno),
        ioprio_set_errno: Some(1),
        committed_read_fault: None,
        side_effects_emitted_after_fault: false,
        replay_cache_eviction: None,
        ledger_path: publisher_runtime_ledger_path(),
        lineage: sample_lineage(),
    })
    .expect("runtime publisher io gate");

    assert_ne!(decision.readahead_outcome, PublisherHintOutcome::Applied);
    assert_ne!(decision.noreuse_outcome, PublisherHintOutcome::Applied);
    assert_eq!(
        decision.ioprio_outcome,
        PublisherIoPriorityOutcome::DegradedBestEffort
    );
    assert!(decision.degraded_hints);
    let degraded_after = metrics
        .counter_value("dcq_recovery_hints_degraded_total")
        .expect("degraded hints counter after");
    let ioprio_after = metrics
        .counter_value("dcq_ioprio_failures_total")
        .expect("ioprio failures counter after");
    assert!(degraded_after >= degraded_before.saturating_add(1));
    assert!(ioprio_after >= ioprio_before.saturating_add(1));
}

#[test]
fn runtime_publisher_tailer_io_gate_committed_fault_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("publisher-tailer-io-ledger.log");

    let err = run_runtime_publisher_tailer_io_gate(RuntimePublisherTailerIoInput {
        hint_fd_provenance: observed_publisher_hint_fd_provenance(true, true),
        enforce_idle_ioprio: true,
        ioprio_set_attempted: true,
        requested_ioprio_class: PublisherIoPriorityClass::Idle,
        readahead_errno: None,
        noreuse_errno: None,
        ioprio_set_errno: None,
        committed_read_fault: Some(RuntimePublisherCommittedReadFaultInput {
            fault: PublisherCommittedReadFault::Eio,
            read_offset: 16,
            committed_end_bytes: 32,
        }),
        side_effects_emitted_after_fault: false,
        replay_cache_eviction: None,
        ledger_path: &ledger_path,
        lineage: sample_lineage(),
    })
    .expect_err("committed-range eio must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(record.reason, IncidentLedgerReason::CommittedReadFault);
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert_eq!(
        record.closed_authority,
        dcq::incident::ClosedAuthority::ReplayAdmission
    );
    assert!(record
        .detail
        .contains("PUBLISHER_RUNTIME_GATE:COMMITTED_READ_FAULT"));
}

#[test]
fn runtime_publisher_tailer_io_gate_side_effect_after_fault_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp
        .path()
        .join("publisher-side-effect-after-fault-ledger.log");

    let err = run_runtime_publisher_tailer_io_gate(RuntimePublisherTailerIoInput {
        hint_fd_provenance: observed_publisher_hint_fd_provenance(true, true),
        enforce_idle_ioprio: true,
        ioprio_set_attempted: true,
        requested_ioprio_class: PublisherIoPriorityClass::Idle,
        readahead_errno: None,
        noreuse_errno: None,
        ioprio_set_errno: None,
        committed_read_fault: Some(RuntimePublisherCommittedReadFaultInput {
            fault: PublisherCommittedReadFault::Eio,
            read_offset: 16,
            committed_end_bytes: 32,
        }),
        side_effects_emitted_after_fault: true,
        replay_cache_eviction: None,
        ledger_path: &ledger_path,
        lineage: sample_lineage(),
    })
    .expect_err("side effects after a reported read fault must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(
        record.reason,
        IncidentLedgerReason::CommittedRegionCorruption
    );
    assert!(record.invalid_segment);
    assert_eq!(
        record.response_class,
        FailureResponseClass::IsolateScopeHardStop
    );
    assert_eq!(record.closed_authority, ClosedAuthority::ReplayAdmission);
    assert!(record
        .detail
        .contains("PUBLISHER_RUNTIME_GATE:SIDE_EFFECT_AFTER_FAULT"));
}

#[test]
fn runtime_publisher_tailer_io_gate_requires_idle_ioprio_attempt_expected() {
    let missing_attempt = run_runtime_publisher_tailer_io_gate(RuntimePublisherTailerIoInput {
        hint_fd_provenance: observed_publisher_hint_fd_provenance(true, true),
        enforce_idle_ioprio: true,
        ioprio_set_attempted: false,
        requested_ioprio_class: PublisherIoPriorityClass::Idle,
        readahead_errno: None,
        noreuse_errno: None,
        ioprio_set_errno: None,
        committed_read_fault: None,
        side_effects_emitted_after_fault: false,
        replay_cache_eviction: None,
        ledger_path: publisher_runtime_ledger_path(),
        lineage: sample_lineage(),
    })
    .expect_err("idle ioprio policy must require an ioprio_set attempt");
    assert!(matches!(missing_attempt, DcqError::FailClosed(_)));

    let non_idle = run_runtime_publisher_tailer_io_gate(RuntimePublisherTailerIoInput {
        hint_fd_provenance: observed_publisher_hint_fd_provenance(true, true),
        enforce_idle_ioprio: true,
        ioprio_set_attempted: true,
        requested_ioprio_class: PublisherIoPriorityClass::BestEffort,
        readahead_errno: None,
        noreuse_errno: None,
        ioprio_set_errno: None,
        committed_read_fault: None,
        side_effects_emitted_after_fault: false,
        replay_cache_eviction: None,
        ledger_path: publisher_runtime_ledger_path(),
        lineage: sample_lineage(),
    })
    .expect_err("idle ioprio policy must reject non-idle requested class");
    assert!(matches!(non_idle, DcqError::FailClosed(_)));
}

#[test]
fn runtime_publisher_tailer_io_gate_accepts_clamped_cache_eviction_publication_expected() {
    let decision = run_runtime_publisher_tailer_io_gate(RuntimePublisherTailerIoInput {
        replay_cache_eviction: Some(RuntimePublisherCacheEvictionInput {
            replay_range: CacheEvictionRequest {
                segment_id: 44,
                start: 0,
                end: 32 * 1024,
            },
            committed_end_bytes: 32 * 1024,
            safe_evict_end_bytes: 20 * 1024,
            cache_hot_window_bytes: 4 * 1024,
            page_size_bytes: 4096,
            direct_dontneed_attempted: false,
            coordinator_publish_invoked: true,
            published_request: Some(CacheEvictionRequest {
                segment_id: 44,
                start: 0,
                end: 16 * 1024,
            }),
        }),
        ..publisher_tailer_io_ok()
    })
    .expect("clamped publish range must pass");

    assert_eq!(
        decision.cache_eviction_request,
        Some(CacheEvictionRequest {
            segment_id: 44,
            start: 0,
            end: 16 * 1024,
        })
    );
}

#[test]
fn runtime_publisher_tailer_io_gate_rejects_missing_cache_eviction_publish_expected() {
    let err = run_runtime_publisher_tailer_io_gate(RuntimePublisherTailerIoInput {
        replay_cache_eviction: Some(RuntimePublisherCacheEvictionInput {
            replay_range: CacheEvictionRequest {
                segment_id: 1,
                start: 0,
                end: 4096,
            },
            committed_end_bytes: 4096,
            safe_evict_end_bytes: 4096,
            cache_hot_window_bytes: 0,
            page_size_bytes: 4096,
            direct_dontneed_attempted: false,
            coordinator_publish_invoked: false,
            published_request: Some(CacheEvictionRequest {
                segment_id: 1,
                start: 0,
                end: 4096,
            }),
        }),
        ..publisher_tailer_io_ok()
    })
    .expect_err("replay cache eviction must be published through coordinator");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_publisher_tailer_io_gate_rejects_direct_dontneed_expected() {
    let err = run_runtime_publisher_tailer_io_gate(RuntimePublisherTailerIoInput {
        replay_cache_eviction: Some(RuntimePublisherCacheEvictionInput {
            replay_range: CacheEvictionRequest {
                segment_id: 2,
                start: 0,
                end: 8192,
            },
            committed_end_bytes: 8192,
            safe_evict_end_bytes: 8192,
            cache_hot_window_bytes: 0,
            page_size_bytes: 4096,
            direct_dontneed_attempted: true,
            coordinator_publish_invoked: true,
            published_request: Some(CacheEvictionRequest {
                segment_id: 2,
                start: 0,
                end: 8192,
            }),
        }),
        ..publisher_tailer_io_ok()
    })
    .expect_err("direct dontneed must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
