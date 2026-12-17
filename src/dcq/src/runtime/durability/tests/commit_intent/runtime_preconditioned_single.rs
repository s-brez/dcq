use super::*;

#[test]
fn runtime_preconditioned_single_flight_waits_for_writeback_ready_expected() {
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
    durability.single_flight_conveyor = true;
    durability.preconditioned_single_flight_conveyor = true;
    durability.commit_intent_max_residence_ns = 0;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    assert_eq!(first.group_id, 1);
    assert_eq!(
        durability.pending_barrier_requests.len(),
        1,
        "preconditioned single-flight must not issue before writeback covers the target"
    );
    assert_eq!(
        durability
            .in_flight_commit_count()
            .saturating_sub(durability.pending_barrier_requests.len() as u64),
        0,
        "no durability fence should be active while the only target waits for writeback"
    );
    assert!(
        !durability.has_barrier_issue_progress(),
        "preconditioned single-flight issue hint must remain false before writeback covers the target"
    );
    assert!(
        durability.has_pending_barrier_issue_work(),
        "preconditioned single-flight pending-work hint should stay true while the local intent waits for writeback readiness"
    );
    assert!(
        !durability.bounded_completion_poll_progress_available_nonblocking(),
        "bounded completion polling should not report progress before the writeback precondition can issue the local intent"
    );
    let waiting_token = durability.bounded_completion_poll_progress_token_nonblocking();
    assert!(
        !waiting_token.progress_available(),
        "writeback-waiting token must not advertise completion-poll progress"
    );
    durability
        .pending_barrier_requests
        .front_mut()
        .expect("pending preconditioned barrier request")
        .submitted_at = RuntimeTimingStart::capture_offset_ago(Duration::from_millis(2));

    let mut observed = Vec::new();
    durability
        .poll_completed_commits_into(&mut observed)
        .expect("poll pending preconditioned single-flight request");
    assert!(
        observed.is_empty(),
        "target must not issue before writeback covers the committed end"
    );
    let pending_request = durability
        .pending_barrier_requests
        .front()
        .expect("pending preconditioned barrier request after unready poll");
    assert_eq!(
        pending_request
            .submitted
            .timing
            .commit_intent_writeback_precondition_reason_code,
        RUNTIME_WRITEBACK_PRECONDITION_REASON_NOT_ENQUEUED,
        "unready precondition poll must identify the lagging writeback runway state"
    );
    assert!(
        pending_request
            .submitted
            .timing
            .commit_intent_writeback_precondition_lag_bytes
            > 0,
        "unready precondition poll must report the lagging byte distance"
    );

    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        first.barrier_submitted_end_bytes,
    )
    .expect("mark proactive writeback complete through first target");
    assert!(
        durability.has_barrier_issue_progress(),
        "preconditioned single-flight issue hint should become true once writeback covers the target"
    );
    assert!(
        durability.bounded_completion_poll_progress_available_nonblocking(),
        "bounded completion polling should report progress once writeback readiness can release the local intent"
    );
    let ready_token = durability.bounded_completion_poll_progress_token_nonblocking();
    assert_ne!(
        waiting_token, ready_token,
        "writeback readiness must change the bounded completion poll token"
    );
    assert!(
        ready_token.progress_available(),
        "writeback-ready token must advertise issue progress"
    );
    assert!(
        durability.has_pending_barrier_issue_work(),
        "pending-work hint should remain true until polling releases the ready intent to the barrier worker"
    );

    poll_runtime_commit_completion_with_test_deadline(&mut durability, &mut observed, 1);
    let first_completion = observed
        .iter()
        .copied()
        .find(|completion| completion.committed_group_id == 1)
        .expect("first preconditioned single-flight completion");
    assert!(durability.pending_barrier_requests.is_empty());
    assert!(
        !durability.has_pending_barrier_issue_work(),
        "pending-work hint should clear once the local intent has been released"
    );
    assert_eq!(
        first_completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::SingleFlightReady.code()
    );
    assert!(
        first_completion
            .timing
            .commit_intent_writeback_precondition_ns
            >= 1_000_000,
        "writeback readiness wait must be reported separately from barrier queue residence"
    );
    assert_eq!(
        first_completion.timing.commit_intent_residence_ns, 0,
        "barrier-ready enqueue should not include upstream writeback precondition wait"
    );
    assert_eq!(
        first_completion.timing.barrier_queue_reason_code,
        RUNTIME_BARRIER_QUEUE_REASON_WRITEBACK_NOT_READY,
        "preconditioned single-flight residence should classify as writeback-not-ready"
    );
    assert_eq!(
        first_completion
            .timing
            .commit_intent_writeback_precondition_reason_code,
        RUNTIME_WRITEBACK_PRECONDITION_REASON_NOT_ENQUEUED,
        "completion timing must preserve the sampled precondition reason"
    );
    assert!(
        first_completion
            .timing
            .commit_intent_writeback_precondition_lag_bytes
            > 0,
        "completion timing must preserve the sampled precondition byte lag"
    );
}

#[test]
fn runtime_preconditioned_single_flight_issue_ready_helper_releases_ready_target_expected() {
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
    durability.single_flight_conveyor = true;
    durability.preconditioned_single_flight_conveyor = true;
    durability.commit_intent_max_residence_ns = 0;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    assert_eq!(
        durability
            .flush_pending_commit_intents_if_issue_ready()
            .expect("unready issue-ready poll should be safe"),
        0
    );
    assert_eq!(durability.pending_barrier_requests.len(), 1);

    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        first.barrier_submitted_end_bytes,
    )
    .expect("mark proactive writeback complete through first target");
    assert_eq!(
        durability
            .flush_pending_commit_intents_if_issue_ready()
            .expect("ready issue poll should release the target"),
        1
    );
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "ready target should leave the local intent queue and wait only for ordered completion"
    );
    assert_eq!(
        durability
            .in_flight_commit_count()
            .saturating_sub(durability.pending_barrier_requests.len() as u64),
        1
    );
}

#[test]
fn runtime_preconditioned_single_flight_full_pending_ring_releases_ready_prefix_before_enqueue_expected(
) {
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
    let pretouch_config =
        RuntimeMappedSegmentPretouchConfig::from_append_limits(test_append_limits())
            .expect("pretouch config");
    let mut durability =
        RuntimeDurabilityAppender::new_with_pretouch_config_runtime_policy_and_barrier_queue_capacity(
        &prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
            pretouch_config,
            SealRuntimePolicy::cold_path(),
            4,
    )
    .expect("durability appender");
    let (request_tx, request_rx) =
        barrier_channel::bounded::<RuntimeBarrierRequest>(RUNTIME_BARRIER_QUEUE_CAPACITY);
    let (completion_tx, completion_rx) =
        barrier_channel::bounded::<RuntimeBarrierCompletion>(RUNTIME_BARRIER_QUEUE_CAPACITY);
    durability.barrier_worker = RuntimeBarrierWorker {
        release_tx: None,
        request_tx: Some(request_tx),
        completion_rx,
        join_handle: None,
        failed: Arc::new(AtomicBool::new(false)),
        failed_reason: Arc::new(AtomicU8::new(RuntimeBarrierWorker::FAILED_REASON_NONE)),
        coalesced_pairs: Arc::new(AtomicU64::new(0)),
        phase_state: Arc::new(PreparedBarrierPhaseState::new(false)),
        deadline_budget_ns: 0,
        enqueue_deadline_budget_ns: 0,
    };
    durability.single_flight_conveyor = true;
    durability.preconditioned_single_flight_conveyor = true;
    durability.commit_intent_max_residence_ns = 0;
    durability.pending_barrier_requests =
        std::collections::VecDeque::with_capacity(durability.barrier_queue_capacity);

    let pending_capacity = durability.pending_barrier_requests.capacity();
    let mut pending = Vec::with_capacity(pending_capacity);
    for record in 0..pending_capacity {
        let commit = durability
            .submit_raw_payload_async(&[record as u8])
            .expect("seed full pending preconditioned ring");
        pending.push(commit);
    }
    assert_eq!(durability.pending_barrier_requests.len(), pending_capacity);

    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        pending[0].barrier_submitted_end_bytes,
    )
    .expect("mark only the first pending target writeback-ready");

    assert_eq!(
        durability
            .flush_pending_commit_intents_for_reason(RuntimeCommitIntentFlushReason::Pressure)
            .expect("pressure should release a writeback-ready prefix"),
        1
    );
    let released = request_rx
        .try_recv()
        .expect("pressure release should submit one barrier request");
    let completion_timing = runtime_commit_timing(
        released.submitted.timing,
        0,
        0,
        0,
        0,
        0,
        released.submitted.timing.deadline_slack_at_enqueue_ns,
        released.submitted.timing.deadline_slack_at_enqueue_ns,
        PreparedBarrierTiming::default(),
        0,
    );
    completion_tx
        .send(RuntimeBarrierCompletion {
            submitted: released.submitted,
            result: Ok(()),
            timing: completion_timing,
            completed_at: RuntimeTimingStart::capture_always(),
        })
        .expect("inject released prefix completion");

    let admitted = durability
        .submit_raw_payload_async(b"next")
        .expect("full in-flight ring should collect released prefix completion before enqueue");
    assert_eq!(admitted.group_id, (pending_capacity + 1) as u64);
    assert_eq!(
        durability.pending_barrier_requests.len(),
        pending_capacity,
        "completion collection should make one timing slot and the new commit intent should occupy the pending slot"
    );
    assert_eq!(
        durability
            .in_flight_commit_count()
            .saturating_sub(durability.pending_barrier_requests.len() as u64),
        0,
        "the released prefix completion should be consumed before admitting the new intent"
    );

    let completion = durability
        .ready_commits
        .pop_front()
        .expect("released prefix completion should be ready");
    assert_eq!(
        completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::Pressure.code()
    );
    assert_eq!(completion.timing.commit_intent_pending_count_at_flush, 1);
    assert_eq!(
        completion.timing.commit_intent_missing_target_groups,
        completion
            .timing
            .commit_intent_target_groups
            .saturating_sub(completion.timing.commit_intent_pending_count_at_flush)
    );
}

#[test]
fn runtime_preconditioned_single_flight_age_cap_bounds_ready_partial_without_deadline_expected() {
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
    durability.single_flight_conveyor = true;
    durability.preconditioned_single_flight_conveyor = true;
    durability.barrier_max_coalesce = 4;
    durability.commit_intent_max_residence_ns = 1_000_000;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        first.barrier_submitted_end_bytes,
    )
    .expect("mark first writeback target ready");
    assert!(
        !durability.has_barrier_issue_progress(),
        "age-cap bounded partial cohort should wait while residence has slack"
    );
    assert_eq!(
        durability
            .flush_pending_commit_intents_if_issue_ready()
            .expect("ready partial issue poll should be safe before age cap"),
        0
    );
    assert!(
        !durability.bounded_completion_poll_progress_available_nonblocking(),
        "bounded completion polling should not report progress while a ready partial cohort still has age-cap slack"
    );

    let aged_at = RuntimeTimingStart::capture_offset_ago(Duration::from_millis(2));
    let pending = durability
        .pending_barrier_requests
        .front_mut()
        .expect("first request should remain pending until age cap");
    pending.submitted_at = aged_at;
    pending.residence_started_at = aged_at;
    assert!(
        !durability.has_barrier_issue_progress(),
        "age-capped ready partial cohort should not force a hot issue hint"
    );
    assert!(
        durability.bounded_completion_poll_progress_available_nonblocking(),
        "bounded completion polling should report progress once age-cap enforcement is due"
    );
    assert_eq!(
        durability
            .flush_pending_commit_intents_if_age_cap_due()
            .expect("age cap should release ready partial cohort"),
        1
    );
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "age-capped ready target should leave only ordered completion in flight"
    );

    let mut completions = Vec::new();
    poll_runtime_commit_completion_with_test_deadline(
        &mut durability,
        &mut completions,
        first.group_id,
    );
    let completion = completions
        .iter()
        .copied()
        .find(|completion| completion.committed_group_id == first.group_id)
        .expect("age-capped first completion");
    assert_eq!(
        completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::OldestAgeCap.code()
    );
    assert_eq!(completion.timing.commit_intent_pending_count_at_flush, 1);
    assert_eq!(completion.timing.commit_intent_missing_target_groups, 3);
}

#[test]
fn runtime_preconditioned_single_flight_holds_ready_partial_until_target_expected() {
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
    durability.single_flight_conveyor = true;
    durability.preconditioned_single_flight_conveyor = true;
    durability.barrier_max_coalesce = 3;
    durability.barrier_worker.deadline_budget_ns = 60_000_000_000;
    durability.barrier_deadline_guard_ns = 0;
    durability.commit_intent_max_residence_ns = 0;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        first.barrier_submitted_end_bytes,
    )
    .expect("mark first writeback target ready");
    assert!(
        !durability.has_barrier_issue_progress(),
        "bounded preconditioned single-flight should not report issue progress for a sub-target ready cohort"
    );
    assert_eq!(
        durability
            .flush_pending_commit_intents_if_issue_ready()
            .expect("ready partial issue poll should be safe"),
        0,
        "bounded preconditioned single-flight should hold a ready partial cohort while deadline has slack"
    );
    assert_eq!(durability.pending_barrier_requests.len(), 1);

    let second = durability
        .submit_raw_payload_async(b"second")
        .expect("submit second async raw payload");
    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        second.barrier_submitted_end_bytes,
    )
    .expect("mark second writeback target ready");
    assert_eq!(
        durability
            .flush_pending_commit_intents_if_issue_ready()
            .expect("second ready partial issue poll should be safe"),
        0
    );
    assert_eq!(durability.pending_barrier_requests.len(), 2);

    let third = durability
        .submit_raw_payload_async(b"third")
        .expect("submit third async raw payload");
    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        third.barrier_submitted_end_bytes,
    )
    .expect("mark third writeback target ready");
    assert!(
        durability.has_barrier_issue_progress(),
        "full writeback-ready target should report issue progress"
    );
    assert_eq!(
        durability
            .flush_pending_commit_intents_if_issue_ready()
            .expect("full target issue poll should release the cohort"),
        3
    );
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "full target should leave only ordered completions in flight"
    );

    let mut completions = Vec::new();
    for target in [first.group_id, second.group_id, third.group_id] {
        poll_runtime_commit_completion_with_test_deadline(
            &mut durability,
            &mut completions,
            target,
        );
        assert!(
            completions
                .iter()
                .any(|completion| completion.committed_group_id == target),
            "target group {target} should complete"
        );
    }
    let third_completion = completions
        .iter()
        .copied()
        .find(|completion| completion.committed_group_id == third.group_id)
        .expect("third completion");
    assert!(
        third_completion.timing.barrier_groups_covered_by_fence >= 2,
        "coalesced fence should cover a multi-group target"
    );
    assert_eq!(
        third_completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::TargetReached.code()
    );
    assert_eq!(
        third_completion.timing.commit_intent_pending_count_at_flush,
        3
    );
    assert_eq!(
        third_completion.timing.commit_intent_missing_target_groups,
        0
    );
}

#[test]
fn runtime_preconditioned_single_flight_holds_ready_prefix_until_deadline_expected() {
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
    durability.single_flight_conveyor = true;
    durability.preconditioned_single_flight_conveyor = true;
    durability.barrier_worker.deadline_budget_ns = 60_000_000_000;
    durability.barrier_deadline_guard_ns = 30_000_000_000;
    durability.commit_intent_max_residence_ns = 0;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    let second = durability
        .submit_raw_payload_async(b"second")
        .expect("submit second async raw payload");
    assert_eq!(first.group_id, 1);
    assert_eq!(second.group_id, 2);
    assert_eq!(durability.pending_barrier_requests.len(), 2);

    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        first.barrier_submitted_end_bytes,
    )
    .expect("mark only first writeback target ready");

    let mut observed = Vec::new();
    for _ in 0..10 {
        durability
            .poll_completed_commits_into(&mut observed)
            .expect("poll before ready-prefix deadline");
        assert!(
            observed
                .iter()
                .all(|completion| completion.committed_group_id != first.group_id),
            "partial ready prefixes should be held while the deadline still has slack"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        durability.pending_barrier_requests.len(),
        2,
        "steady-state cadence should keep coalescing while only an older prefix is ready"
    );

    let aged_at = RuntimeTimingStart::capture_offset_ago(Duration::from_secs(45));
    let first_request = durability
        .pending_barrier_requests
        .front_mut()
        .expect("first pending preconditioned request");
    first_request.submitted_at = aged_at;
    first_request.residence_started_at = aged_at;
    first_request.deadline_started_at = aged_at;

    poll_runtime_commit_completion_with_test_deadline(
        &mut durability,
        &mut observed,
        first.group_id,
    );
    let first_completion = observed
        .iter()
        .copied()
        .find(|completion| completion.committed_group_id == first.group_id)
        .expect("first ready-prefix completion");
    assert!(
        observed
            .iter()
            .all(|completion| completion.committed_group_id != second.group_id),
        "later target must not complete before its writeback precondition is ready"
    );
    assert_eq!(
        durability.pending_barrier_requests.len(),
        1,
        "only the writeback-ready prefix should issue to the barrier worker"
    );
    assert_eq!(
        first_completion.timing.commit_intent_pending_count_at_flush,
        1
    );
    assert!(
        first_completion
            .timing
            .commit_intent_writeback_precondition_ns
            >= 1_000_000
    );
    assert_eq!(
        first_completion
            .timing
            .commit_intent_next_barrier_target_bytes,
        first.barrier_submitted_end_bytes
    );
    assert!(
        first_completion
            .timing
            .commit_intent_writeback_completed_end_at_flush_bytes
            <= first.barrier_submitted_end_bytes
    );
    assert_eq!(
        first_completion.timing.commit_intent_ready_prefix_issued, 1,
        "deadline-forced partial ready prefix must be explicitly reported"
    );
    assert_eq!(
        first_completion
            .timing
            .commit_intent_writeback_precondition_reason_code,
        RUNTIME_WRITEBACK_PRECONDITION_REASON_READY_PREFIX_HELD_FOR_COHORT,
        "held ready prefixes should be distinguished from unready writeback lag"
    );
    assert_eq!(
        first_completion
            .timing
            .commit_intent_ready_prefix_fragmentation_groups,
        1,
        "the later unready target should be reported as ready-prefix fragmentation"
    );

    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        second.barrier_submitted_end_bytes,
    )
    .expect("mark second writeback target ready");
    let aged_at = RuntimeTimingStart::capture_offset_ago(Duration::from_secs(45));
    let second_request = durability
        .pending_barrier_requests
        .front_mut()
        .expect("second request should remain pending after first ready-prefix release");
    second_request.submitted_at = aged_at;
    second_request.residence_started_at = aged_at;
    second_request.deadline_started_at = aged_at;
    poll_runtime_commit_completion_with_test_deadline(
        &mut durability,
        &mut observed,
        second.group_id,
    );
    assert!(
        observed
            .iter()
            .any(|completion| completion.committed_group_id == second.group_id),
        "second target should issue once its writeback precondition is ready"
    );
}

#[test]
fn runtime_preconditioned_single_flight_submits_full_target_behind_active_fence_expected() {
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
    durability.single_flight_conveyor = true;
    durability.preconditioned_single_flight_conveyor = true;
    durability.barrier_max_coalesce = 2;
    durability.commit_intent_max_residence_ns = 0;

    // A queued first request can still coalesce with both followers.
    // Hold its physical fence open until the ready pair reaches the worker queue.
    let (entered, first_fence) = crossbeam_channel::bounded(1);
    let (resume, release) = crossbeam_channel::bounded(1);
    durability
        .barrier_worker
        .phase_state
        .first_fence
        .set((entered, release))
        .unwrap();
    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        first.barrier_submitted_end_bytes,
    )
    .expect("mark first writeback target ready");
    let mut completions = Vec::new();
    durability
        .poll_completed_commits_into(&mut completions)
        .expect("release first preconditioned request to barrier worker");
    assert!(completions.is_empty());
    assert!(durability.pending_barrier_requests.is_empty());
    assert_eq!(
        durability
            .in_flight_commit_count()
            .saturating_sub(durability.pending_barrier_requests.len() as u64),
        1,
        "first request should remain outstanding until its ordered completion is consumed"
    );

    assert_eq!(
        first_fence
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("first fence"),
        first.group_id,
    );
    let second = durability
        .submit_raw_payload_async(b"second")
        .expect("submit second async raw payload");
    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        second.barrier_submitted_end_bytes,
    )
    .expect("mark second writeback target ready");
    assert_eq!(
        durability.pending_barrier_requests.len(),
        1,
        "partial ready cohort must stay local behind the active fence"
    );

    let third = durability
        .submit_raw_payload_async(b"third")
        .expect("submit third async raw payload");
    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        third.barrier_submitted_end_bytes,
    )
    .expect("mark third writeback target ready");
    assert_eq!(
        durability.pending_barrier_requests.len(),
        2,
        "full target should wait for a submit/poll edge after writeback catches up"
    );

    let fourth = durability
        .submit_raw_payload_async(b"fourth")
        .expect("submit fourth async raw payload");
    assert_eq!(fourth.group_id, 4);
    assert_eq!(
        durability.pending_barrier_requests.len(),
        1,
        "the writeback-ready two-group target should submit behind the active fence"
    );
    assert_eq!(
        durability
            .pending_barrier_requests
            .front()
            .expect("fourth request should remain pending")
            .submitted
            .group_id,
        fourth.group_id
    );

    assert_eq!(durability.commit_progress.snapshot_acquire().0, 0);
    resume.try_send(()).expect("let the first fence complete");

    for target in [first.group_id, second.group_id, third.group_id] {
        poll_runtime_commit_completion_with_test_deadline(
            &mut durability,
            &mut completions,
            target,
        );
        assert!(
            completions
                .iter()
                .any(|completion| completion.committed_group_id == target),
            "target group {target} should complete"
        );
    }

    let second_completion = completions
        .iter()
        .copied()
        .find(|completion| completion.committed_group_id == second.group_id)
        .expect("second completion");
    let third_completion = completions
        .iter()
        .copied()
        .find(|completion| completion.committed_group_id == third.group_id)
        .expect("third completion");
    for completion in [second_completion, third_completion] {
        // The two ready groups must alternate physical slots after group one.
        assert_eq!(completion.timing.barrier_groups_covered_by_fence, 1);
        assert_eq!(
            completion.timing.commit_intent_flush_reason_code,
            RuntimeCommitIntentFlushReason::TargetReached.code()
        );
        assert_eq!(completion.timing.commit_intent_pending_count_at_flush, 2);
        assert_eq!(completion.timing.commit_intent_missing_target_groups, 0);
    }
}

#[test]
fn runtime_preconditioned_single_flight_deadline_releases_partial_ready_target_behind_active_fence_expected(
) {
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
    durability.single_flight_conveyor = true;
    durability.preconditioned_single_flight_conveyor = true;
    durability.barrier_max_coalesce = 1;
    durability.barrier_worker.deadline_budget_ns = 60_000_000_000;
    durability.barrier_deadline_guard_ns = 30_000_000_000;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        first.barrier_submitted_end_bytes,
    )
    .expect("mark first writeback target ready");
    durability
        .flush_pending_commit_intents_if_issue_ready()
        .expect("release first preconditioned request to barrier worker");
    assert!(durability.pending_barrier_requests.is_empty());
    assert_eq!(
        durability
            .in_flight_commit_count()
            .saturating_sub(durability.pending_barrier_requests.len() as u64),
        1
    );
    durability.barrier_max_coalesce = 4;

    let second = durability
        .submit_raw_payload_async(b"second")
        .expect("submit second async raw payload");
    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        second.barrier_submitted_end_bytes,
    )
    .expect("mark second writeback target ready");
    let aged_at = RuntimeTimingStart::capture_offset_ago(Duration::from_secs(45));
    {
        let pending = durability
            .pending_barrier_requests
            .front_mut()
            .expect("second request should remain pending behind active fence");
        pending.submitted_at = aged_at;
        pending.residence_started_at = aged_at;
        pending.deadline_started_at = aged_at;
    }
    assert!(
        !durability.has_pending_barrier_issue_work(),
        "deadline-forced partial cohort should not add wall-clock work to hot pending-work hints"
    );

    let mut completions = Vec::new();
    durability
        .poll_completed_commits_into(&mut completions)
        .expect("deadline poll releases partial ready target behind active fence");
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "deadline-forced partial cohort should be submitted without another producer edge"
    );

    for target in [first.group_id, second.group_id] {
        poll_runtime_commit_completion_with_test_deadline(
            &mut durability,
            &mut completions,
            target,
        );
        assert!(
            completions
                .iter()
                .any(|completion| completion.committed_group_id == target),
            "target group {target} should complete"
        );
    }
    let second_completion = completions
        .iter()
        .copied()
        .find(|completion| completion.committed_group_id == second.group_id)
        .expect("second deadline-forced completion");
    assert_eq!(
        second_completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::Deadline.code()
    );
    assert_eq!(
        second_completion
            .timing
            .commit_intent_pending_count_at_flush,
        1
    );
    assert_eq!(
        second_completion.timing.commit_intent_missing_target_groups,
        3
    );
}

#[test]
fn runtime_preconditioned_single_flight_pressure_reason_labels_force_partial_ready_target_expected()
{
    for reason in [
        RuntimeCommitIntentFlushReason::CaptureConservation,
        RuntimeCommitIntentFlushReason::RawStageResourcePressure,
        RuntimeCommitIntentFlushReason::StrictLowRate,
    ] {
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
        durability.commit_intent_batching = true;
        durability.single_flight_conveyor = true;
        durability.preconditioned_single_flight_conveyor = true;
        durability.barrier_max_coalesce = 1;
        durability.barrier_worker.deadline_budget_ns = 60_000_000_000;
        durability.barrier_deadline_guard_ns = 0;

        let first = durability
            .submit_raw_payload_async(b"first")
            .expect("submit first async raw payload");
        crate::barrier::record_writeback_completed_end(
            &prepared.path,
            first.barrier_submitted_end_bytes,
        )
        .expect("mark first writeback target ready");
        let mut completions = Vec::new();
        durability
            .poll_completed_commits_into(&mut completions)
            .expect("release first preconditioned request to barrier worker");
        durability.barrier_max_coalesce = 4;

        let second = durability
            .submit_raw_payload_async(b"second")
            .expect("submit second async raw payload");
        crate::barrier::record_writeback_completed_end(
            &prepared.path,
            second.barrier_submitted_end_bytes,
        )
        .expect("mark second writeback target ready");

        assert_eq!(
            durability
                .flush_pending_commit_intents_for_reason(reason)
                .expect("pressure reason should force ready partial target"),
            1,
            "{reason:?} should force partial release behind an active fence"
        );
        assert!(
            durability.pending_barrier_requests.is_empty(),
            "{reason:?} should not leave the ready partial target pending"
        );

        let completion = durability
            .wait_for_commit_group(second.group_id)
            .expect("wait pressure-forced raw payload");
        assert_eq!(
            completion.timing.commit_intent_flush_reason_code,
            reason.code()
        );
        assert_eq!(completion.timing.commit_intent_pending_count_at_flush, 1);
        assert_eq!(completion.timing.commit_intent_missing_target_groups, 3);
    }
}

#[test]
fn runtime_preconditioned_single_flight_age_cap_is_pending_issue_work_expected() {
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
    durability.single_flight_conveyor = true;
    durability.preconditioned_single_flight_conveyor = true;
    durability.barrier_max_coalesce = 1;
    durability.barrier_worker.deadline_budget_ns = 60_000_000_000;
    durability.barrier_deadline_guard_ns = 0;
    durability.commit_intent_max_residence_ns = 1_000_000;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        first.barrier_submitted_end_bytes,
    )
    .expect("mark first writeback target ready");
    let mut completions = Vec::new();
    durability
        .poll_completed_commits_into(&mut completions)
        .expect("release first preconditioned request to barrier worker");
    assert!(durability.pending_barrier_requests.is_empty());
    assert_eq!(
        durability
            .in_flight_commit_count()
            .saturating_sub(durability.pending_barrier_requests.len() as u64),
        1,
        "first request must remain an active ordered-completion dependency"
    );
    durability.barrier_max_coalesce = 4;

    let second = durability
        .submit_raw_payload_async(b"second")
        .expect("submit second async raw payload");
    crate::barrier::record_writeback_completed_end(
        &prepared.path,
        second.barrier_submitted_end_bytes,
    )
    .expect("mark second writeback target ready");
    let aged_at = RuntimeTimingStart::capture_offset_ago(Duration::from_millis(2));
    {
        let pending = durability
            .pending_barrier_requests
            .front_mut()
            .expect("second request should remain pending behind active fence");
        pending.submitted_at = aged_at;
        pending.residence_started_at = aged_at;
    }
    assert!(
        !durability.has_pending_barrier_issue_work(),
        "age-capped partial ready cohort should not add wall-clock work to hot pending-work hints"
    );
    assert!(
        durability.has_age_capped_pending_barrier_issue_work(),
        "test-only age-cap helper should still expose bounded pending work"
    );
    assert!(
        durability.has_age_capped_ready_barrier_issue_work(),
        "test-only age-cap helper should still expose writeback-ready pending work"
    );
    assert!(
        durability.bounded_completion_poll_progress_available_nonblocking(),
        "bounded completion polling should report progress once age-cap enforcement is due"
    );

    durability
        .poll_completed_commits_into(&mut completions)
        .expect("age-cap poll releases partial ready target behind active fence");
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "age-capped partial cohort should issue without waiting for another producer edge"
    );

    for target in [first.group_id, second.group_id] {
        poll_runtime_commit_completion_with_test_deadline(
            &mut durability,
            &mut completions,
            target,
        );
        assert!(
            completions
                .iter()
                .any(|completion| completion.committed_group_id == target),
            "target group {target} should complete"
        );
    }
    let second_completion = completions
        .iter()
        .copied()
        .find(|completion| completion.committed_group_id == second.group_id)
        .expect("second age-cap completion");
    assert_eq!(
        second_completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::OldestAgeCap.code()
    );
    assert_eq!(
        second_completion
            .timing
            .commit_intent_pending_count_at_flush,
        1
    );
    assert_eq!(
        second_completion.timing.commit_intent_missing_target_groups,
        3
    );
}
