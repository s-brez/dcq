use super::*;

#[test]
fn runtime_lifecycle_controller_enforces_raw_before_normalize_expected() {
    let mut controller = RuntimeLifecycleController::default();
    let eligibility_table = runtime_eligibility_table();
    let err = controller
        .record_normalization_attempt(default_normalization_input(&eligibility_table))
        .expect_err("normalization before raw commit must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_lifecycle_controller_enforces_header_only_fast_path_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut controller = RuntimeLifecycleController::default();
    controller
        .record_raw_commit(
            &sample_identity(),
            SourceKind::RawCapture,
            true,
            &tmp.path().join("ledger.log"),
        )
        .expect("raw commit");
    let eligibility_table = runtime_eligibility_table();
    let err = controller
        .record_normalization_attempt(RuntimeNormalizationInput {
            payload_parsing_invoked: true,
            ..default_normalization_input(&eligibility_table)
        })
        .expect_err("header-only eligibility must reject payload parsing");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_lifecycle_controller_quarantine_verdict_blocks_replay_admission_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut controller = RuntimeLifecycleController::default();
    controller
        .record_raw_commit(
            &sample_identity(),
            SourceKind::RawCapture,
            true,
            &tmp.path().join("ledger.log"),
        )
        .expect("raw commit");
    let eligibility_table = runtime_eligibility_table();
    let verdict = controller
        .record_normalization_attempt(RuntimeNormalizationInput {
            ts_event: DCQ_U64_UNDEF,
            ..default_normalization_input(&eligibility_table)
        })
        .expect("normalization verdict");
    assert_eq!(verdict, EligibilityVerdict::Quarantine);
    let mut coalescer = runtime_replay_admission_coalescer();
    let err = controller
        .record_replay_admission_commit(&mut coalescer, admit_terminal_range(0), 10, false)
        .expect_err("replay admission requires replay-eligible normalization");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn runtime_lifecycle_controller_record_raw_commit_requires_resolved_profile_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let mut controller = RuntimeLifecycleController::default();
    let err = controller
        .record_raw_commit(
            &sample_identity(),
            SourceKind::RawCapture,
            false,
            &ledger_path,
        )
        .expect_err("unresolved profile must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let entries = read_ledger_entries(&ledger_path).expect("ledger entries");
    assert_eq!(entries.len(), 1);
    let decoded = decode_incident_ledger_entry(&entries[0]).expect("decode");
    assert_eq!(decoded.reason, IncidentLedgerReason::ValidationFailure);
    assert!(decoded.detail.contains("VERSION_PIN_RESOLUTION_FAILED"));
}

#[test]
fn runtime_lifecycle_controller_record_raw_commit_version_mismatch_logs_incident_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let mut controller = RuntimeLifecycleController::default();
    controller
        .record_raw_commit(
            &sample_identity(),
            SourceKind::RawCapture,
            true,
            &ledger_path,
        )
        .expect("first raw commit");

    let changed_identity = DcqIdentity::new(
        "node-a",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"cccccccccccccccccccccccccccccccc"),
        alias_normalization_profile_id(b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    )
    .expect("changed identity");
    let err = controller
        .record_raw_commit(
            &changed_identity,
            SourceKind::RawCapture,
            true,
            &ledger_path,
        )
        .expect_err("version change without partition roll must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let entries = read_ledger_entries(&ledger_path).expect("ledger entries");
    assert_eq!(entries.len(), 1);
    let decoded = decode_incident_ledger_entry(&entries[0]).expect("decode");
    assert_eq!(decoded.reason, IncidentLedgerReason::ValidationFailure);
    assert!(decoded
        .detail
        .contains("VERSION_PIN_MISMATCH_WITHOUT_PARTITION_ROLL"));
}

#[test]
fn runtime_raw_capture_sink_exposes_strict_hot_path_contract_expected() {
    let mut sink = RuntimeRawCaptureSink::new(8).expect("sink");
    let no_bp_contract =
        <RuntimeRawCaptureSink as dcq::RawCaptureSink>::no_bp_hot_path_contract(&sink);
    assert_eq!(no_bp_contract, dcq::NoBpHotPathSinkContract::strict());
    let bp_contract = <RuntimeRawCaptureSink as dcq::RawCaptureSink>::bp_hot_path_contract(&sink);
    assert_eq!(bp_contract, dcq::BpHotPathSinkContract::strict());
    assert!(
        <RuntimeRawCaptureSink as dcq::RawCaptureSink>::no_bp_hot_path_runtime_observation(&sink)
            .is_some()
    );
    assert!(
        <RuntimeRawCaptureSink as dcq::RawCaptureSink>::bp_hot_path_runtime_observation(&sink)
            .is_some()
    );
    sink.stage_raw_payload(b"raw").expect("stage");
    let err = sink
        .stage_raw_payload(&[0u8; 16])
        .expect_err("oversize stage must fail");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_lifecycle_controller_record_raw_commit_with_durability_persists_marker_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = sample_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Raw,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity.clone(),
    )
    .expect("prepare raw segment");
    let mut sink = RuntimeRawCaptureSink::new(runtime_append_limits().max_raw_record_bytes)
        .expect("runtime sink");
    sink.stage_raw_payload(b"raw-capture-frame")
        .expect("stage raw payload");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        runtime_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");
    let mut controller = RuntimeLifecycleController::default();
    let ledger_path = tmp.path().join("ledger.log");
    let commit = controller
        .record_raw_commit_with_durability(
            &mut sink,
            &mut durability,
            &identity,
            SourceKind::RawCapture,
            true,
            &ledger_path,
        )
        .expect("durable raw commit");
    assert!(!sink.has_staged_payload());
    assert_eq!(commit.committed_group_id, 1);
    assert!(commit.committed_end_bytes > DATA_START as u64);
    let (slot0, slot1) = read_raw_marker_slots(&prepared.path).expect("read marker slots");
    let marker0 = CommitMarker::from_bytes(&slot0).expect("slot0 marker");
    let marker1 = CommitMarker::from_bytes(&slot1).expect("slot1 marker");
    let marker = if marker0.committed_group_id > marker1.committed_group_id {
        marker0
    } else {
        marker1
    };
    assert_eq!(marker.committed_group_id, 1);
    assert_eq!(marker.committed_end_bytes, commit.committed_end_bytes);
    assert_eq!(marker.committed_candidate_seq, 0);
    assert_eq!(marker.committed_replay_seq_next, 0);
    let eligibility_table = runtime_eligibility_table();
    let verdict = controller
        .record_normalization_attempt(default_normalization_input(&eligibility_table))
        .expect("normalization gate after durable raw commit");
    assert_eq!(verdict, EligibilityVerdict::ReplayEligible);
}

#[test]
fn runtime_durability_appender_async_raw_submit_advances_committed_only_on_ordered_completion_expected(
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = sample_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Raw,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare raw segment");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        runtime_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");

    let first = durability
        .submit_raw_payload_async(b"raw-capture-frame-1")
        .expect("submit first raw");
    let second = durability
        .submit_raw_payload_async(b"raw-capture-frame-2")
        .expect("submit second raw");
    let submitted_state = durability.state();
    assert_eq!(first.group_id, 1);
    assert_eq!(second.group_id, 2);
    assert_eq!(submitted_state.committed_end_bytes, DATA_START as u64);
    assert_eq!(submitted_state.raw_disposition_seq_next, 0);
    assert_eq!(
        submitted_state.barrier_submitted_end_bytes,
        second.barrier_submitted_end_bytes
    );
    assert_eq!(durability.in_flight_commit_count(), 2);

    let mut completions = Vec::with_capacity(2);
    for _ in 0..1_000 {
        durability
            .poll_completed_commits_into(&mut completions)
            .expect("poll completions");
        if completions.len() == 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(completions.len(), 2);
    assert_eq!(completions[0].committed_group_id, 1);
    assert_eq!(completions[1].committed_group_id, 2);
    assert_eq!(completions[1].raw_disposition_seq_next, 2);

    let committed_state = durability.state();
    assert_eq!(
        committed_state.committed_end_bytes,
        second.barrier_submitted_end_bytes
    );
    assert_eq!(committed_state.raw_disposition_seq_next, 2);
    assert_eq!(durability.in_flight_commit_count(), 0);
    let (slot0, slot1) = read_raw_marker_slots(&prepared.path).expect("read marker slots");
    let marker = [
        CommitMarker::from_bytes(&slot0).ok(),
        CommitMarker::from_bytes(&slot1).ok(),
    ]
    .into_iter()
    .flatten()
    .max_by_key(|marker| marker.committed_group_id)
    .expect("at least one marker slot must contain ordered async completion");
    assert_eq!(marker.committed_group_id, 2);
    assert_eq!(
        marker.committed_end_bytes,
        committed_state.committed_end_bytes
    );
    assert_eq!(marker.committed_candidate_seq, 0);
    assert_eq!(marker.committed_replay_seq_next, 0);
}

#[cfg(feature = "failpoints")]
#[test]
fn runtime_barrier_worker_stops_after_failed_group_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = sample_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Raw,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare raw segment");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        runtime_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");

    struct RemovePoint;
    impl Drop for RemovePoint {
        fn drop(&mut self) {
            fail::remove("CP-003");
        }
    }
    let _restore = RemovePoint;
    fail::cfg("CP-003", "return").expect("configure barrier failpoint");
    let first = durability
        .submit_raw_payload_async(b"raw-capture-frame-1")
        .expect("submit first raw");
    assert_eq!(first.group_id, 1);

    for _ in 0..1_000 {
        if durability.barrier_worker_failed_for_test() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        durability.barrier_worker_failed_for_test(),
        "barrier worker should publish failure before accepting another group"
    );
    let state_before_second = durability.state();
    let err = durability
        .submit_raw_payload_async(b"raw-capture-frame-2")
        .expect_err("barrier failure must block the next submit before mapped writes");
    assert!(
        matches!(
            err,
            dcq::DcqError::HardStop("failpoint-injected crash point")
        ),
        "unexpected {err:?}"
    );
    assert_eq!(
        durability.state(),
        state_before_second,
        "failed barrier must not allow the next submit to advance segment cursors"
    );

    let mut observed_failure = false;
    let mut completions = Vec::with_capacity(2);
    for _ in 0..1_000 {
        match durability.poll_completed_commits_into(&mut completions) {
            Ok(_) => std::thread::sleep(Duration::from_millis(1)),
            Err(err) => {
                assert!(!format!("{err:#}").is_empty());
                observed_failure = true;
                break;
            }
        }
    }
    assert_eq!(durability.state(), state_before_second);
    assert!(completions.is_empty());
    assert!(observed_failure, "barrier failure should be observed");

    let err = durability
        .submit_raw_payload_async(b"raw-capture-frame-3")
        .expect_err("barrier worker must stop after failed group");
    assert!(
        matches!(
            err,
            dcq::DcqError::HardStop("runtime barrier worker failed")
        ),
        "unexpected {err:?}"
    );

    let (slot0, slot1) = read_raw_marker_slots(&prepared.path).expect("read marker slots");
    let marker0 = CommitMarker::from_bytes(&slot0).ok();
    let marker1 = CommitMarker::from_bytes(&slot1).ok();
    let max_group = marker0
        .iter()
        .chain(marker1.iter())
        .map(|marker| marker.committed_group_id)
        .max()
        .unwrap_or(0);
    assert!(
        max_group <= 1,
        "later queued group must not publish a marker after failed group; max_group={max_group}"
    );
}

#[test]
fn runtime_lifecycle_controller_record_replay_admission_commit_with_durability_updates_marker_expected(
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = sample_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity.clone(),
    )
    .expect("prepare candidate segment");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        runtime_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState {
            committed_candidate_seq: 1,
            ..RuntimeDurabilityState::default()
        },
    )
    .expect("durability appender");
    let mut controller = RuntimeLifecycleController::default();
    let ledger_path = tmp.path().join("ledger.log");
    controller
        .record_raw_commit(&identity, SourceKind::RawCapture, true, &ledger_path)
        .expect("raw lifecycle gate");
    let eligibility_table = runtime_eligibility_table();
    controller
        .record_normalization_attempt(default_normalization_input(&eligibility_table))
        .expect("normalization lifecycle gate");
    let mut coalescer = runtime_replay_admission_coalescer();
    let outcome = controller
        .record_replay_admission_commit_with_durability(
            &mut coalescer,
            admit_terminal_range(0),
            10,
            false,
            &mut durability,
        )
        .expect("durable replay_admission commit");
    assert_eq!(outcome.emitted.len(), 1);
    controller
        .validate_publish_gate(true)
        .expect("publish gate after durable replay_admission commit");
    let state = durability.state();
    assert_eq!(state.candidate_disposition_seq_next, 1);
    assert_eq!(state.committed_replay_seq_next, 1);
    assert_eq!(state.committed_candidate_seq, 1);
    let (_slot0, slot1) = read_raw_marker_slots(&prepared.path).expect("read marker slots");
    let marker = CommitMarker::from_bytes(&slot1).expect("slot1 marker");
    assert_eq!(marker.committed_group_id, 1);
    assert_eq!(marker.committed_candidate_seq, 1);
    assert_eq!(marker.committed_replay_seq_next, 1);
    assert_eq!(marker.committed_end_bytes, state.committed_end_bytes);
}

#[test]
fn runtime_durability_appender_commit_normalized_dbn_payload_updates_marker_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = sample_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity.clone(),
    )
    .expect("prepare candidate segment");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        runtime_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");

    let commit = durability
        .commit_normalized_dbn_payload(b"normalized-dbn-frame")
        .expect("commit data dbn");
    let state = durability.state();
    assert_eq!(state.committed_candidate_seq, 1);
    assert_eq!(state.candidate_disposition_seq_next, 0);
    assert_eq!(state.committed_replay_seq_next, 0);
    assert_eq!(state.raw_disposition_seq_next, 0);
    assert_eq!(commit.committed_group_id, 1);

    let (_slot0, slot1) = read_raw_marker_slots(&prepared.path).expect("read marker slots");
    let marker = CommitMarker::from_bytes(&slot1).expect("slot1 marker");
    assert_eq!(marker.committed_group_id, 1);
    assert_eq!(marker.committed_candidate_seq, 1);
    assert_eq!(marker.committed_replay_seq_next, 0);
    assert_eq!(marker.committed_end_bytes, state.committed_end_bytes);
}

#[test]
fn runtime_durability_appender_commit_replay_index_checkpoint_persists_state_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = sample_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity.clone(),
    )
    .expect("prepare candidate segment");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        runtime_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState {
            committed_candidate_seq: 1,
            candidate_disposition_seq_next: 1,
            committed_replay_seq_next: 1,
            raw_disposition_seq_next: 1,
            ..RuntimeDurabilityState::default()
        },
    )
    .expect("durability appender");

    let commit = durability
        .commit_replay_index_checkpoint()
        .expect("commit replay index checkpoint");
    let state = durability.state();
    assert_eq!(state.committed_candidate_seq, 1);
    assert_eq!(state.candidate_disposition_seq_next, 1);
    assert_eq!(state.committed_replay_seq_next, 1);
    assert_eq!(state.raw_disposition_seq_next, 1);
    assert_eq!(commit.committed_group_id, 1);

    let (_slot0, slot1) = read_raw_marker_slots(&prepared.path).expect("read marker slots");
    let marker = CommitMarker::from_bytes(&slot1).expect("slot1 marker");
    assert_eq!(marker.committed_group_id, 1);
    assert_eq!(marker.committed_candidate_seq, 1);
    assert_eq!(marker.committed_replay_seq_next, 1);
    assert_eq!(marker.committed_end_bytes, state.committed_end_bytes);
    let checkpoints =
        decode_checkpoint_snapshot(&marker.checkpoint_snapshot).expect("decode checkpoints");
    let publisher = checkpoints
        .iter()
        .find(|entry| entry.tailer_id == TAILER_ID_PUBLISHER)
        .expect("publisher checkpoint");
    let publisher_payload =
        decode_publisher_checkpoint_payload(&publisher.payload).expect("publisher payload");
    assert_eq!(publisher_payload.accepted_replay_seq_next, 1);
}

#[test]
fn runtime_lifecycle_controller_rejects_publish_before_replay_admission_expected() {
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
    let mut controller = RuntimeLifecycleController::default();
    controller
        .startup(RuntimeStartupInput {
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
        .expect_err("publish gate must fail before replay_admission commit");
    assert!(matches!(err, DcqError::HardStop(_)));
}
