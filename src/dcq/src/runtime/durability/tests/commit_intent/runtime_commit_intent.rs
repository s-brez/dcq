use super::*;

#[test]
fn runtime_commit_intent_batcher_forms_two_group_coverage_before_worker_expected() {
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
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = true;
    durability.barrier_max_coalesce = 2;
    durability.commit_intent_max_residence_ns = 60_000_000_000;
    durability.barrier_worker.deadline_budget_ns = 60_000_000_000;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    assert_eq!(first.group_id, 1);
    assert_eq!(durability.pending_barrier_requests.len(), 1);

    let second = durability
        .submit_raw_payload_async(b"second")
        .expect("submit second async raw payload");
    assert_eq!(second.group_id, 2);
    assert!(durability.pending_barrier_requests.is_empty());

    let first_completion = durability
        .wait_for_commit_group(first.group_id)
        .expect("wait first raw payload");
    let second_completion = durability
        .wait_for_commit_group(second.group_id)
        .expect("wait second raw payload");

    assert_eq!(first_completion.timing.barrier_groups_covered_by_fence, 2);
    assert_eq!(second_completion.timing.barrier_groups_covered_by_fence, 2);
    assert_eq!(first_completion.timing.barrier_coalesced_waiter_count, 1);
    assert_eq!(second_completion.timing.barrier_target_extended_count, 1);
}

#[test]
fn commit_intent_residence_precedes_worker_queue_time_without_moving_the_deadline() {
    // A single held intent separates local residence from worker scheduling.
    // Pin only the optional diagnostic clock, leaving the deadline clock live.
    for timed in [true, false] {
        let (_dir, mut appender) = runtime_durability_for_ordered_completion_test();
        let (_, requests, _results) = install_test_barrier_worker_with_receiver(&mut appender);
        appender.single_flight_conveyor = false;
        appender.commit_intent_batching = true;
        appender.barrier_max_coalesce = 2;
        appender.commit_intent_max_residence_ns = 60_000_000_000;
        appender.barrier_worker.deadline_budget_ns = 60_000_000_000;
        appender.submit_raw_payload_async(b"held").unwrap();
        let local = appender.pending_barrier_requests.front_mut().unwrap();
        let deadline = local
            .deadline_started_at
            .deadline_after_ns(local.deadline_budget_ns);
        assert!(deadline.is_some());
        local.submitted_at = if timed {
            RuntimeTimingStart::capture_offset_ago(Duration::from_millis(22))
        } else {
            RuntimeTimingStart::disabled()
        };
        let before = std::time::Instant::now();
        assert_eq!(appender.flush_pending_commit_intents().unwrap(), 1);
        let released = requests.try_recv().unwrap();
        let after = std::time::Instant::now();
        assert_eq!(
            released
                .deadline_started_at
                .deadline_after_ns(released.deadline_budget_ns),
            deadline
        );
        let queued = released.submitted_at.deadline_after_ns(0);
        let residence = released.submitted.timing.commit_intent_residence_ns;
        if timed {
            assert!(residence >= 22_000_000);
            assert!(
                (before..=after).contains(&queued.unwrap()),
                "local hold counted as worker time"
            );
        } else {
            assert_eq!(residence, 0);
            assert!(queued.is_none());
        }
        assert_eq!(appender.in_flight_commit_count(), 1);
    }
}

#[test]
fn runtime_commit_intent_deadline_clock_is_always_on_expected() {
    let (request_tx, _request_rx) =
        barrier_channel::bounded::<RuntimeBarrierRequest>(RUNTIME_BARRIER_QUEUE_CAPACITY);
    let (_completion_tx, completion_rx) =
        barrier_channel::bounded::<RuntimeBarrierCompletion>(RUNTIME_BARRIER_QUEUE_CAPACITY);
    let worker = RuntimeBarrierWorker {
        release_tx: None,
        request_tx: Some(request_tx),
        completion_rx,
        join_handle: None,
        failed: Arc::new(AtomicBool::new(false)),
        failed_reason: Arc::new(AtomicU8::new(RuntimeBarrierWorker::FAILED_REASON_NONE)),
        coalesced_pairs: Arc::new(AtomicU64::new(0)),
        phase_state: Arc::new(PreparedBarrierPhaseState::new(false)),
        deadline_budget_ns: 1_000_000,
        enqueue_deadline_budget_ns: 0,
    };
    let mut submitted = submitted_commit_for_test(1);

    let request = worker
        .prepare_request(prepared_operation_for_test(1), &mut submitted)
        .expect("prepare deadline request");
    std::thread::sleep(Duration::from_millis(1));

    assert!(
        request.deadline_started_at.elapsed_ns() > 0,
        "deadline maturation must not depend on diagnostic runtime timing"
    );
    if !crate::barrier::runtime_durability_timing_enabled() {
        assert_eq!(
            request.submitted_at.elapsed_ns(),
            0,
            "phase timing should remain disabled while deadline timing stays live"
        );
    }
    assert!(
        request.residence_started_at.elapsed_ns() > 0,
        "commit-intent residence bounds must not depend on diagnostic runtime timing"
    );
}

#[test]
fn runtime_barrier_enqueue_deadline_arms_after_local_commit_intent_expected() {
    let (request_tx, request_rx) =
        barrier_channel::bounded::<RuntimeBarrierRequest>(RUNTIME_BARRIER_QUEUE_CAPACITY);
    let (_completion_tx, completion_rx) =
        barrier_channel::bounded::<RuntimeBarrierCompletion>(RUNTIME_BARRIER_QUEUE_CAPACITY);
    let worker = RuntimeBarrierWorker {
        release_tx: None,
        request_tx: Some(request_tx),
        completion_rx,
        join_handle: None,
        failed: Arc::new(AtomicBool::new(false)),
        failed_reason: Arc::new(AtomicU8::new(RuntimeBarrierWorker::FAILED_REASON_NONE)),
        coalesced_pairs: Arc::new(AtomicU64::new(0)),
        phase_state: Arc::new(PreparedBarrierPhaseState::new(false)),
        deadline_budget_ns: 0,
        enqueue_deadline_budget_ns: 1_000_000,
    };
    let mut submitted = submitted_commit_for_test(1);
    let request = worker
        .prepare_request(prepared_operation_for_test(1), &mut submitted)
        .expect("prepare request with enqueue-only deadline");
    assert_eq!(
        request.deadline_budget_ns, 0,
        "enqueue-only deadlines must not drive local commit-intent release policy"
    );

    worker
        .submit_request(request)
        .expect("submit request with enqueue-only deadline");
    let submitted_request = request_rx
        .try_recv()
        .expect("barrier request should be queued");
    assert_eq!(submitted_request.deadline_budget_ns, 1_000_000);
    assert_eq!(
        submitted_request.submitted.timing.deadline_budget_ns,
        1_000_000
    );
    assert_eq!(
        submitted_request
            .submitted
            .timing
            .deadline_slack_at_enqueue_ns,
        1_000_000
    );
}

#[test]
fn runtime_commit_intent_deadline_issue_now_fences_single_group_expected() {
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
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = true;
    durability.barrier_max_coalesce = 2;
    durability.barrier_worker.deadline_budget_ns = 60_000_000_000;

    let pending = durability
        .submit_raw_payload_async(b"single")
        .expect("submit single async raw payload");
    assert_eq!(pending.group_id, 1);
    assert_eq!(
        durability.pending_barrier_requests.len(),
        1,
        "deadline-capped path may hold one group only while it remains before its issue deadline"
    );

    let completion = durability
        .wait_for_commit_group(pending.group_id)
        .expect("wait single raw payload");

    assert_eq!(completion.timing.barrier_groups_covered_by_fence, 1);
    assert_eq!(completion.timing.commit_intent_pending_count_at_flush, 1);
    assert_eq!(
        completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::WaitForCommit.code()
    );
    assert_eq!(completion.timing.commit_intent_target_groups, 2);
    assert_eq!(completion.timing.commit_intent_missing_target_groups, 1);
    assert!(
        completion.timing.barrier_deadline_slack_at_start_ns > 0,
        "single-group fence should start before the configured deadline"
    );
}

#[test]
fn runtime_commit_intent_roll_critical_issues_pending_group_expected() {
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
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = true;
    durability.barrier_max_coalesce = 2;

    let pending = durability
        .submit_raw_payload_async(b"roll-critical")
        .expect("submit roll-critical raw payload");
    assert_eq!(
        durability.pending_barrier_requests.len(),
        1,
        "batched commit intent should be locally held before the roll-critical flush"
    );

    assert_eq!(
        durability
            .flush_pending_commit_intents_for_reason(RuntimeCommitIntentFlushReason::RollCritical,)
            .expect("roll-critical flush"),
        1
    );
    assert_eq!(durability.pending_barrier_requests.len(), 0);

    let completion = durability
        .wait_for_commit_group(pending.group_id)
        .expect("wait roll-critical raw payload");

    assert_eq!(completion.timing.commit_intent_pending_count_at_flush, 1);
    assert_eq!(
        completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::RollCritical.code()
    );
    assert_eq!(completion.timing.commit_intent_target_groups, 2);
    assert_eq!(completion.timing.commit_intent_missing_target_groups, 1);
}

#[test]
fn runtime_commit_intent_deadline_due_issues_one_group_without_hard_stop_expected() {
    check_single_group_deadline(Duration::from_secs(45), false);
}

#[test]
fn expired_commit_intent_stops_before_fence_start() {
    check_single_group_deadline(Duration::from_secs(61), true);
}

fn check_single_group_deadline(write_age: Duration, expect_expired: bool) {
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
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = true;
    durability.barrier_max_coalesce = 2;
    durability.barrier_deadline_guard_ns = 30_000_000_000;
    durability.barrier_worker.deadline_budget_ns = 60_000_000_000;

    let prior_fence = durability.commit_progress.snapshot_acquire();
    let pending = durability
        .submit_raw_payload_async(b"single")
        .expect("submit single async raw payload");
    assert_eq!(pending.group_id, 1);
    assert!(
        durability.pending_barrier_requests.len() == 1,
        "first group should remain pending until its issue deadline"
    );
    let aged_at = RuntimeTimingStart::capture_offset_ago(write_age);
    let pending_request = durability
        .pending_barrier_requests
        .front_mut()
        .expect("pending request");
    pending_request.submitted_at = RuntimeTimingStart::disabled();
    pending_request.deadline_started_at = aged_at;
    durability
        .flush_pending_commit_intents_if_issue_ready()
        .expect("release single group at the issue guard");
    assert!(durability.pending_barrier_requests.is_empty());
    let result = durability.wait_for_commit_group(pending.group_id);
    if expect_expired {
        assert!(
            matches!(&result, Err(DcqError::HardStop(reason))
                if reason.contains("deadline missed before fence start")
                    && reason.contains("timing_unavailable")),
            "disabled queue timing cannot attribute the expired fence to a worker: {result:?}"
        );
        assert_eq!(durability.state().committed_end_bytes, DATA_START as u64);
        assert_eq!(durability.commit_progress.snapshot_acquire(), prior_fence);
        return;
    }
    let completion = result.expect("guard released the request before its deadline");
    assert!(completion.timing.barrier_deadline_slack_at_start_ns > 0);
    assert_eq!(completion.timing.barrier_groups_covered_by_fence, 1);
    assert_eq!(completion.timing.commit_intent_pending_count_at_flush, 1);
    assert_eq!(
        completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::Deadline.code()
    );
    assert_eq!(completion.timing.commit_intent_target_groups, 2);
    assert_eq!(completion.timing.commit_intent_missing_target_groups, 1);
    assert_eq!(
        completion.timing.commit_intent_target_not_safe_reason_code,
        RuntimeCommitIntentFlushReason::Deadline.code()
    );
}

#[test]
fn runtime_commit_intent_age_cap_issues_partial_cohort_expected() {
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
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = true;
    durability.barrier_max_coalesce = 4;
    durability.commit_intent_max_residence_ns = 1_000_000;

    let pending = durability
        .submit_raw_payload_async(b"age-capped")
        .expect("submit age-capped async raw payload");
    assert_eq!(pending.group_id, 1);
    assert_eq!(
        durability.pending_barrier_requests.len(),
        1,
        "single pending group should wait while below the age cap"
    );
    assert!(
        !durability.bounded_completion_poll_progress_available_nonblocking(),
        "below-target non-single-flight commit intents should not force bounded polling before the age cap"
    );

    {
        let aged_at = RuntimeTimingStart::capture_offset_ago(Duration::from_millis(2));
        let pending_request = durability
            .pending_barrier_requests
            .front_mut()
            .expect("pending request");
        pending_request.submitted_at = aged_at;
        pending_request.residence_started_at = aged_at;
    }
    assert!(
        durability.bounded_completion_poll_progress_available_nonblocking(),
        "age-capped non-single-flight commit intents must wake bounded polling so no_bp can release a partial terminal cohort"
    );
    let mut completions = Vec::new();
    let _completed = durability
        .poll_completed_commits_into_bounded(&mut completions, 1)
        .expect("bounded age-cap poll");
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "age cap should release the partial cohort without waiting for target coverage"
    );

    let completion = completions
        .into_iter()
        .find(|completion| completion.committed_group_id == pending.group_id)
        .map(Ok)
        .unwrap_or_else(|| durability.wait_for_commit_group(pending.group_id))
        .expect("wait age-capped raw payload");

    assert_eq!(completion.timing.barrier_groups_covered_by_fence, 1);
    assert_eq!(completion.timing.commit_intent_pending_count_at_flush, 1);
    assert_eq!(
        completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::OldestAgeCap.code()
    );
    assert_eq!(completion.timing.commit_intent_target_groups, 4);
    assert_eq!(completion.timing.commit_intent_missing_target_groups, 3);
    assert_eq!(
        completion.timing.commit_intent_target_not_safe_reason_code,
        RuntimeCommitIntentFlushReason::OldestAgeCap.code()
    );
    assert!(
        completion.timing.commit_intent_residence_ns >= durability.commit_intent_max_residence_ns,
        "timing should report the age-cap residence that caused the partial flush"
    );
}

#[test]
fn runtime_commit_intent_age_cap_clock_is_always_on_expected() {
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
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = true;
    durability.barrier_max_coalesce = 4;
    durability.commit_intent_max_residence_ns = 1_000_000;

    let pending = durability
        .submit_raw_payload_async(b"age-capped")
        .expect("submit age-capped async raw payload");
    assert_eq!(pending.group_id, 1);
    assert_eq!(durability.pending_barrier_requests.len(), 1);
    std::thread::sleep(Duration::from_millis(2));

    assert_eq!(
        durability
            .flush_pending_commit_intents_if_age_cap_due()
            .expect("age-cap flush"),
        1
    );
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "age cap should use an always-on residence clock even when diagnostic timing is disabled"
    );
}

#[test]
fn runtime_commit_intent_deadline_allows_target_coverage_before_worker_expected() {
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
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = true;
    durability.barrier_max_coalesce = 2;
    durability.barrier_worker.deadline_budget_ns = 60_000_000_000;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    assert_eq!(durability.pending_barrier_requests.len(), 1);
    let second = durability
        .submit_raw_payload_async(b"second")
        .expect("submit second async raw payload");
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "target coverage should flush before the barrier worker when the second group is ready"
    );

    let first_completion = durability
        .wait_for_commit_group(first.group_id)
        .expect("wait first raw payload");
    let second_completion = durability
        .wait_for_commit_group(second.group_id)
        .expect("wait second raw payload");

    assert_eq!(first_completion.timing.barrier_groups_covered_by_fence, 2);
    assert_eq!(second_completion.timing.barrier_groups_covered_by_fence, 2);
    assert_eq!(
        first_completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::TargetReached.code()
    );
    assert_eq!(first_completion.timing.commit_intent_target_groups, 2);
    assert_eq!(
        first_completion.timing.commit_intent_missing_target_groups,
        0
    );
    assert!(
        first_completion
            .timing
            .commit_intent_deadline_slack_at_flush_ns
            > 0
    );
}
