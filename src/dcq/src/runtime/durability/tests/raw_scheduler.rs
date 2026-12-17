use super::*;

#[test]
fn expired_barrier_with_diagnostic_clock_disabled_cannot_extend_to_next_group() {
    let pending = [
        barrier_request_with_elapsed_deadline_for_test(1, 1_000, Duration::from_secs(1)),
        barrier_request_with_deadline_for_test(2, 60_000_000_000),
    ];
    assert_eq!(
        RuntimeBarrierWorker::coalescible_prefix_len(&pending, 2, RuntimeTimingStart::disabled()),
        1
    );
}

#[test]
fn runtime_barrier_scheduler_coalesces_consecutive_requests_expected() {
    let pending = vec![barrier_request_for_test(1), barrier_request_for_test(2)];
    assert_eq!(
        RuntimeBarrierWorker::coalescible_prefix_len(&pending, 16, RuntimeTimingStart::capture()),
        2
    );
}

#[test]
fn runtime_barrier_scheduler_stops_at_nonconsecutive_request_expected() {
    let pending = vec![barrier_request_for_test(1), barrier_request_for_test(3)];
    assert_eq!(
        RuntimeBarrierWorker::coalescible_prefix_len(&pending, 16, RuntimeTimingStart::capture()),
        1
    );
}

#[test]
fn runtime_barrier_scheduler_detects_completed_coverage_expected() {
    let progress = CommitProgress::new(2, DATA_START as u64 + 2);
    assert!(RuntimeBarrierWorker::request_is_covered_by_progress(
        &barrier_request_for_test(1),
        &progress,
    ));
    assert!(!RuntimeBarrierWorker::request_is_covered_by_progress(
        &barrier_request_for_test(3),
        &progress,
    ));
}

#[test]
fn runtime_barrier_scheduler_extends_only_with_live_deadline_slack_expected() {
    let pending = vec![
        barrier_request_with_deadline_for_test(1, 10_000_000),
        barrier_request_with_deadline_for_test(2, 10_000_000),
    ];
    assert_eq!(
        RuntimeBarrierWorker::coalescible_prefix_len(&pending, 16, RuntimeTimingStart::capture()),
        2
    );

    let expired_leader = vec![
        barrier_request_with_deadline_for_test(1, 0),
        barrier_request_with_deadline_for_test(2, 10_000_000),
    ];
    assert_eq!(
        RuntimeBarrierWorker::coalescible_prefix_len(
            &expired_leader,
            16,
            RuntimeTimingStart::capture()
        ),
        1
    );
}

#[test]
fn runtime_barrier_scheduler_forced_overlap_keeps_two_group_coverage_expected() {
    let pending = vec![
        barrier_request_with_deadline_for_test(1, 60_000_000_000),
        barrier_request_with_deadline_for_test(2, 60_000_000_000),
    ];

    assert_eq!(
        RuntimeBarrierWorker::coalescible_prefix_len(&pending, 2, RuntimeTimingStart::capture()),
        2,
        "two already-ready contiguous groups with live slack should share one fence"
    );
}

#[test]
fn runtime_barrier_ready_backlog_limit_extends_already_queued_target_expected() {
    let pending = vec![
        barrier_request_with_deadline_for_test(1, 60_000_000_000),
        barrier_request_with_deadline_for_test(2, 60_000_000_000),
        barrier_request_with_deadline_for_test(3, 60_000_000_000),
        barrier_request_with_deadline_for_test(4, 60_000_000_000),
    ];

    assert_eq!(
        RuntimeBarrierWorker::coalescible_prefix_len(&pending, 2, RuntimeTimingStart::capture()),
        2,
        "configured target coverage still bounds normal fixed-size coalescing"
    );
    assert_eq!(
        RuntimeBarrierWorker::coalescible_prefix_len(&pending, 4, RuntimeTimingStart::capture()),
        4,
        "ready-backlog mode may extend a contiguous target that is already queued"
    );
}

#[test]
fn runtime_barrier_scheduler_rejects_target_extension_after_deadline_expected() {
    let pending = vec![
        barrier_request_with_elapsed_deadline_for_test(1, 1_000, Duration::from_millis(1)),
        barrier_request_with_deadline_for_test(2, 60_000_000_000),
    ];

    assert_eq!(
        RuntimeBarrierWorker::coalescible_prefix_len(
            &pending,
            2,
            RuntimeTimingStart::capture_offset_ago(Duration::from_nanos(0)),
        ),
        1,
        "an expired oldest deadline must force issue-now instead of target extension"
    );
}

#[test]
fn runtime_barrier_scheduler_completed_coverage_avoids_redundant_fence_expected() {
    let mut pending = vec![
        barrier_request_for_test(1),
        barrier_request_for_test(2),
        barrier_request_for_test(3),
    ];
    let (completion_tx, completion_rx) = barrier_channel::bounded(8);
    let progress = CommitProgress::new(2, DATA_START as u64 + 2);

    assert!(RuntimeBarrierWorker::complete_requests_covered_by_progress(
        &mut pending,
        &completion_tx,
        &progress,
        RuntimeTimingStart::capture(),
    ));

    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].operation.committed_group_id, 3);
    let first = completion_rx.try_recv().expect("first covered completion");
    let second = completion_rx.try_recv().expect("second covered completion");
    assert_eq!(first.submitted.group_id, 1);
    assert_eq!(second.submitted.group_id, 2);
    assert_eq!(
        first
            .timing
            .barrier_redundant_fence_avoided_count
            .saturating_add(second.timing.barrier_redundant_fence_avoided_count),
        2
    );
    assert!(completion_rx.try_recv().is_err());
}

#[test]
fn runtime_normalized_dbn_payload_batch_commits_without_record_ref_vector_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare candidate segment");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");
    let first = test_dbn_record(0, 7, 42, 1_000);
    let second = test_dbn_record(1, 7, 43, 2_000);
    let payloads: [&[u8]; 2] = [&first, &second];
    let batch = TestNormalizedDbnBatch {
        payloads: &payloads,
    };

    let commit = durability
        .commit_normalized_dbn_payload_batch(&batch)
        .expect("commit NORMALIZED_DBN payload batch");

    assert_eq!(commit.committed_group_id, 1);
    assert_eq!(durability.state().committed_candidate_seq, 2);
    assert_eq!(durability.state().candidate_disposition_seq_next, 0);
    assert_eq!(durability.state().committed_replay_seq_next, 0);
    let recovered = crate::recovery::recover_segment_with_config(
        &prepared.path,
        crate::recovery::RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..crate::recovery::RecoveryScanConfig::default()
        },
    )
    .expect("recover candidate segment");
    assert_eq!(recovered.committed_group_id, 1);
    assert_eq!(recovered.committed_candidate_seq, 2);
}

#[test]
fn runtime_replay_admission_marker_waits_behind_prior_candidate_submission_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare candidate segment");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");
    let first = test_dbn_record(0, 7, 42, 1_000);
    let first_payloads: [&[u8]; 1] = [&first];
    let first_batch = TestNormalizedDbnBatch {
        payloads: &first_payloads,
    };
    durability
        .commit_normalized_dbn_payload_batch(&first_batch)
        .expect("commit first NORMALIZED_DBN payload");

    let second = test_dbn_record(0, 7, 43, 2_000);
    let second_payloads: [&[u8]; 1] = [&second];
    let second_batch = TestNormalizedDbnBatch {
        payloads: &second_payloads,
    };
    let second_pending = durability
        .submit_next_normalized_dbn_payload_batch_async(&second_batch)
        .expect("submit second NORMALIZED_DBN payload");
    assert_eq!(durability.state().committed_candidate_seq, 1);
    assert_eq!(durability.submitted_candidate_seq, 2);

    let metadata = ReplayAdmissionMetadata::Admit(ReplayAdmitRange {
        candidate_seq_begin: 0,
        candidate_seq_end: 1,
    });
    let metadata_pending = durability
        .submit_next_replay_admission_metadata_async(&metadata, 0)
        .expect("submit replay admission metadata behind candidate payload");
    assert_eq!(
        metadata_pending.group_id,
        second_pending.group_id.saturating_add(1)
    );

    let second_completion = durability
        .wait_for_commit_group(second_pending.group_id)
        .expect("wait second NORMALIZED_DBN payload");
    assert_eq!(second_completion.committed_candidate_seq, 2);
    assert_eq!(second_completion.candidate_disposition_seq_next, 0);
    assert_eq!(second_completion.committed_replay_seq_next, 0);

    let metadata_completion = durability
        .wait_for_commit_group(metadata_pending.group_id)
        .expect("wait replay admission metadata");
    assert_eq!(metadata_completion.committed_candidate_seq, 2);
    assert_eq!(metadata_completion.candidate_disposition_seq_next, 1);
    assert_eq!(metadata_completion.committed_replay_seq_next, 1);

    let recovered = crate::recovery::recover_segment_with_config(
        &prepared.path,
        crate::recovery::RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..crate::recovery::RecoveryScanConfig::default()
        },
    )
    .expect("recover candidate segment");
    assert_eq!(recovered.committed_candidate_seq, 2);
    assert_eq!(recovered.candidate_disposition_seq_next, 1);
    assert_eq!(recovered.committed_replay_seq_next, 1);
}

#[test]
fn runtime_replay_admission_batch_async_advances_replay_extent_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare candidate segment");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");
    let first = test_dbn_record(0, 7, 42, 1_000);
    let second = test_dbn_record(0, 7, 43, 2_000);
    let third = test_dbn_record(1, 7, 44, 3_000);
    let payloads: [&[u8]; 3] = [&first, &second, &third];
    let batch = TestNormalizedDbnBatch {
        payloads: &payloads,
    };
    durability
        .commit_normalized_dbn_payload_batch(&batch)
        .expect("commit NORMALIZED_DBN payload batch");
    assert_eq!(durability.state().committed_candidate_seq, 3);

    let metadata = [
        ReplayAdmissionMetadata::Admit(ReplayAdmitRange {
            candidate_seq_begin: 0,
            candidate_seq_end: 1,
        }),
        ReplayAdmissionMetadata::Admit(ReplayAdmitRange {
            candidate_seq_begin: 1,
            candidate_seq_end: 3,
        }),
    ];
    let pending = durability
        .submit_replay_admission_metadata_batch_async(&metadata, 0)
        .expect("submit batched replay admission metadata");
    let completion = durability
        .wait_for_commit_group(pending.group_id)
        .expect("wait replay admission batch");

    assert_eq!(completion.candidate_disposition_seq_next, 3);
    assert_eq!(completion.committed_replay_seq_next, 3);
    let recovered = crate::recovery::recover_segment_with_config(
        &prepared.path,
        crate::recovery::RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..crate::recovery::RecoveryScanConfig::default()
        },
    )
    .expect("recover candidate segment");
    assert_eq!(recovered.committed_candidate_seq, 3);
    assert_eq!(recovered.candidate_disposition_seq_next, 3);
    assert_eq!(recovered.committed_replay_seq_next, 3);
}

#[test]
fn runtime_normalized_dbn_payload_batch_rejects_malformed_upstream_dbn_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare candidate segment");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");
    let malformed = [1u8; 16];
    let payloads: [&[u8]; 1] = [&malformed];
    let batch = TestNormalizedDbnBatch {
        payloads: &payloads,
    };

    let err = durability
        .commit_normalized_dbn_payload_batch(&batch)
        .expect_err("malformed upstream DBN must not fall back to generic NORMALIZED_DBN");
    assert!(matches!(
        err,
        DcqError::InvalidFormat(_, _) | DcqError::FailClosed(_)
    ));
    assert_eq!(durability.state().committed_candidate_seq, 0);
}

#[test]
fn runtime_normalized_dbn_payload_batch_rejects_record_count_mismatch_expected() {
    struct MismatchBatch<'a> {
        payloads: &'a [&'a [u8]],
    }

    impl NormalizedDbnPayloadBatch for MismatchBatch<'_> {
        fn normalized_dbn_payload_count(&self) -> usize {
            self.payloads.len()
        }

        fn normalized_dbn_payload(&self, index: usize) -> &[u8] {
            self.payloads[index]
        }

        fn normalized_dbn_record_count(&self, _index: usize) -> u32 {
            1
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare candidate segment");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");
    let first = test_dbn_record(0, 7, 42, 1_000);
    let second = test_dbn_record(1, 7, 42, 1_001);
    let joined = [first.as_slice(), second.as_slice()].concat();
    let payloads: [&[u8]; 1] = [joined.as_slice()];
    let batch = MismatchBatch {
        payloads: &payloads,
    };

    let err = durability
        .commit_normalized_dbn_payload_batch(&batch)
        .expect_err("derived DBN record_count must match caller metadata");
    assert!(matches!(err, DcqError::FailClosed(_)));
    assert_eq!(durability.state().committed_candidate_seq, 0);
}

#[test]
fn runtime_raw_payload_batch_commits_with_direct_segment_writer_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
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
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");
    let first = [9u8; 31];
    let second = [7u8; 23];
    let payloads: [&[u8]; 2] = [&first, &second];
    let batch = TestRawCaptureBatch {
        payloads: &payloads,
    };

    let pending = durability
        .submit_raw_payload_batch_async(&batch)
        .expect("submit raw payload batch");
    let pretouch = durability.mapped_segment.pretouch_stats();
    assert!(
        pretouch.pretouched_end_bytes < 2 * 1024 * 1024,
        "direct raw batch writer must not pretouch the full remaining segment"
    );
    let completion = durability
        .wait_for_commit_group(pending.group_id)
        .expect("wait raw payload batch");

    assert_eq!(completion.committed_group_id, 1);
    assert_eq!(durability.state().raw_disposition_seq_next, 2);
    assert_eq!(durability.state().committed_candidate_seq, 0);
    assert_eq!(durability.state().candidate_disposition_seq_next, 0);
    assert_eq!(durability.state().committed_replay_seq_next, 0);
    let recovered = crate::recovery::recover_segment_with_config(
        &prepared.path,
        crate::recovery::RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..crate::recovery::RecoveryScanConfig::default()
        },
    )
    .expect("recover raw segment");
    assert_eq!(recovered.committed_group_id, 1);
    assert_eq!(
        recovered.committed_end_bytes,
        completion.committed_end_bytes
    );
    assert_eq!(recovered.committed_candidate_seq, 0);
    assert_eq!(recovered.candidate_disposition_seq_next, 0);
    assert_eq!(recovered.committed_replay_seq_next, 0);
}

#[test]
fn runtime_raw_recovery_without_replay_checkpoint_skips_replay_scan_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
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
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");
    let first = [9u8; 31];
    let second = [7u8; 23];
    let payloads: [&[u8]; 2] = [&first, &second];
    let batch = TestRawCaptureBatch {
        payloads: &payloads,
    };

    let pending = durability
        .submit_raw_payload_batch_async(&batch)
        .expect("submit raw payload batch");
    let completion = durability
        .wait_for_commit_group(pending.group_id)
        .expect("wait raw payload batch");

    let required = crate::recovery::recover_segment_with_config(
        &prepared.path,
        crate::recovery::RecoveryScanConfig {
            replay_recovery_scan_bytes_max: 1,
            replay_index_checkpoint_required: true,
            ..crate::recovery::RecoveryScanConfig::default()
        },
    )
    .expect("raw recovery must not require replay checkpoint reconstruction");
    assert_eq!(required.committed_end_bytes, completion.committed_end_bytes);
    assert_eq!(required.committed_candidate_seq, 0);
    assert_eq!(required.candidate_disposition_seq_next, 0);
    assert_eq!(required.committed_replay_seq_next, 0);
    assert_eq!(required.audit_trace.replay_scan_bytes_total, 0);

    let recovered = crate::recovery::recover_segment_with_config(
        &prepared.path,
        crate::recovery::RecoveryScanConfig {
            replay_recovery_scan_bytes_max: 1,
            replay_index_checkpoint_required: false,
            ..crate::recovery::RecoveryScanConfig::default()
        },
    )
    .expect("raw recovery must not perform replay checkpoint reconstruction");
    assert_eq!(
        recovered.committed_end_bytes,
        completion.committed_end_bytes
    );
    assert_eq!(recovered.committed_candidate_seq, 0);
    assert_eq!(recovered.candidate_disposition_seq_next, 0);
    assert_eq!(recovered.committed_replay_seq_next, 0);
    assert_eq!(recovered.audit_trace.replay_scan_bytes_total, 0);
}

#[test]
fn runtime_raw_staged_cursor_tracks_open_and_submitted_raw_records_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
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
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");

    assert_eq!(durability.staged_raw_disposition_seq_next(), 0);
    assert_eq!(durability.submitted_raw_disposition_seq_next(), 0);
    durability
        .stage_raw_payload_into_open_block(&[1u8; 16])
        .expect("stage first raw payload");
    durability
        .stage_raw_payload_into_open_block(&[2u8; 16])
        .expect("stage second raw payload");
    assert_eq!(durability.staged_raw_disposition_seq_next(), 2);
    assert_eq!(durability.submitted_raw_disposition_seq_next(), 0);
    assert_eq!(durability.state().raw_disposition_seq_next, 0);

    let pending = durability
        .flush_open_raw_block_async()
        .expect("flush staged raw block");
    assert_eq!(pending.raw_disposition_seq_next, 2);
    assert_eq!(durability.staged_raw_disposition_seq_next(), 2);
    assert_eq!(durability.submitted_raw_disposition_seq_next(), 2);
    assert_eq!(durability.state().raw_disposition_seq_next, 0);

    let completion = durability
        .wait_for_commit_group(pending.group_id)
        .expect("wait raw commit");
    assert_eq!(completion.raw_disposition_seq_next, 2);
    assert_eq!(durability.staged_raw_disposition_seq_next(), 2);
    assert_eq!(durability.submitted_raw_disposition_seq_next(), 2);
    assert_eq!(durability.state().raw_disposition_seq_next, 2);
}

#[test]
fn runtime_raw_flush_pretouch_miss_preserves_open_block_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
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
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");

    durability
        .stage_raw_payload_into_open_block(&[1u8; 16])
        .expect("stage raw payload");
    assert_eq!(durability.open_raw_block_record_count(), 1);
    durability
        .mapped_segment
        .set_pretouched_end_bytes_for_test(DATA_START as u64);

    let err = durability
        .flush_open_raw_block_async()
        .expect_err("pretouch miss should be retryable");
    assert!(matches!(err, DcqError::ResourceExhausted(_)));
    assert_eq!(
        durability.open_raw_block_record_count(),
        1,
        "retryable flush precondition miss must retain staged raw bytes"
    );

    durability
        .maintain_raw_max_payload_stage_pretouch()
        .expect("restore pretouch runway");
    let pending = durability
        .flush_open_raw_block_async()
        .expect("flush preserved raw block");
    assert_eq!(pending.raw_disposition_seq_next, 1);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn runtime_raw_incremental_streaming_store_flush_commits_expected() {
    let selected = crate::append::select_crc_kernel_family(false).expect("select crc kernel");
    if selected == CrcKernelFamily::K0 {
        return;
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Raw,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare raw segment");
    let mut runtime_policy =
        SealRuntimePolicy::cold_path().with_selected_crc_kernel_family(selected);
    runtime_policy.raw_streaming_store_cutoff_bytes = 1;
    runtime_policy.streaming_store_runtime_verified = true;
    let pretouch_config =
        RuntimeMappedSegmentPretouchConfig::from_append_limits(test_append_limits())
            .expect("pretouch config");
    let mut durability = RuntimeDurabilityAppender::new_with_pretouch_config_and_runtime_policy(
        &prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
        pretouch_config,
        runtime_policy,
    )
    .expect("durability appender");

    durability
        .stage_raw_payload_into_open_block(&[0xABu8; 256])
        .expect("stage streaming raw payload");
    let pending = durability
        .flush_open_raw_block_async()
        .expect("flush streaming raw block");
    let completion = durability
        .wait_for_commit_group(pending.group_id)
        .expect("wait raw commit");

    assert_eq!(completion.raw_disposition_seq_next, 1);
    let recovered = crate::recovery::recover_segment_with_config(
        &prepared.path,
        crate::recovery::RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..crate::recovery::RecoveryScanConfig::default()
        },
    )
    .expect("recover raw segment");
    assert_eq!(recovered.committed_group_id, 1);
}
