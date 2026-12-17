use super::*;

#[test]
fn runtime_async_submission_capacity_batches_channel_completions_into_ready_commits_expected() {
    let (_tmp, mut durability) = runtime_durability_for_ordered_completion_test();
    let (_request_tx, completion_tx) = install_test_barrier_worker(&mut durability);
    durability.runtime_durability_timing_enabled = true;
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = false;
    durability.state.next_group_id = 1 + RUNTIME_BARRIER_QUEUE_CAPACITY as u64;
    durability.next_completion_group_id = 1;
    for _ in 0..RUNTIME_BARRIER_QUEUE_CAPACITY {
        durability
            .in_flight_submitted_at
            .push_back(RuntimeTimingStart::capture_always());
    }
    for group_id in 1..=3 {
        completion_tx
            .try_send(timed_barrier_completion_for_test(group_id, Ok(())))
            .expect("send channel completion");
    }

    durability
        .ensure_async_submission_capacity()
        .expect("pressure-path completions should free submission capacity");

    assert_eq!(durability.ready_commits.len(), 3);
    assert_eq!(durability.next_completion_group_id, 4);
    assert_eq!(durability.state.committed_end_bytes, DATA_START as u64 + 3);
    assert_eq!(durability.state.raw_disposition_seq_next, 3);
    assert_eq!(
        durability.in_flight_submitted_at.len(),
        RUNTIME_BARRIER_QUEUE_CAPACITY - 3
    );
    assert!(durability.ordered_completions.is_empty());
    assert_eq!(durability.async_submission_slots_remaining(), 3);
}

#[test]
fn runtime_async_submission_capacity_services_single_flight_pending_ring_after_observable_completion_expected(
) {
    let (_tmp, mut durability) = runtime_durability_for_ordered_completion_test();
    let (_request_tx, request_rx, completion_tx) =
        install_test_barrier_worker_with_receiver(&mut durability);
    durability.single_flight_conveyor = true;
    durability.preconditioned_single_flight_conveyor = false;
    durability.barrier_max_coalesce = 16;
    durability.commit_intent_max_residence_ns = 0;
    durability.pending_barrier_requests =
        std::collections::VecDeque::with_capacity(durability.barrier_max_coalesce);

    let leader = durability
        .submit_raw_payload_async(b"leader")
        .expect("submit single-flight leader");
    assert_eq!(leader.group_id, 1);
    assert!(durability.pending_barrier_requests.is_empty());
    let released_leader = request_rx
        .try_recv()
        .expect("single-flight leader should submit immediately");
    completion_tx
        .try_send(RuntimeBarrierCompletion {
            submitted: released_leader.submitted,
            result: Ok(()),
            timing: runtime_commit_timing(
                released_leader.submitted.timing,
                0,
                0,
                0,
                0,
                0,
                released_leader
                    .submitted
                    .timing
                    .deadline_slack_at_enqueue_ns,
                released_leader
                    .submitted
                    .timing
                    .deadline_slack_at_enqueue_ns,
                PreparedBarrierTiming::default(),
                0,
            ),
            completed_at: RuntimeTimingStart::capture_always(),
        })
        .expect("inject observable leader completion");

    let pending_capacity = durability.pending_barrier_requests.capacity();
    for record in 0..pending_capacity {
        let commit = durability
            .submit_raw_payload_async(&[record as u8])
            .expect("fill single-flight pending ring behind active leader");
        assert_eq!(commit.group_id, 2 + record as u64);
    }
    assert_eq!(durability.pending_barrier_requests.len(), pending_capacity);
    assert_eq!(
        durability.submitted_but_not_pending_commit_count_for_diagnostics(),
        1
    );
    assert!(!durability.has_barrier_issue_progress());

    let admitted = durability
        .submit_raw_payload_async(b"next")
        .expect("observable leader completion should free pending-ring capacity");

    assert_eq!(admitted.group_id, (pending_capacity + 2) as u64);
    assert_eq!(durability.ready_commits.len(), 1);
    assert_eq!(
        durability.ready_commits[0].committed_group_id,
        leader.group_id
    );
    assert_eq!(durability.pending_barrier_requests.len(), 1);
    assert_eq!(
        durability.submitted_but_not_pending_commit_count_for_diagnostics(),
        pending_capacity as u64
    );
    let mut released_pending = 0usize;
    while request_rx.try_recv().is_ok() {
        released_pending = released_pending.saturating_add(1);
    }
    assert_eq!(
        released_pending, pending_capacity,
        "full ready pending cohort should release after the leader completion is consumed"
    );
}

#[test]
fn runtime_candidate_single_flight_pending_capacity_tracks_runtime_queue_expected() {
    assert_eq!(
        RuntimeDurabilityAppender::pending_barrier_request_capacity_for_profile(
            DcqKind::Candidate,
            true,
            false,
            64,
            16,
        ),
        64,
        "candidate replay-admission single-flight backlog must be bounded by the runtime queue, not one coalesce target"
    );
    assert_eq!(
        RuntimeDurabilityAppender::pending_barrier_request_capacity_for_profile(
            DcqKind::Raw,
            true,
            false,
            64,
            16,
        ),
        16,
        "raw non-preconditioned single-flight capacity remains the coalesce target"
    );
    assert_eq!(
        RuntimeDurabilityAppender::pending_barrier_request_capacity_for_profile(
            DcqKind::Raw,
            true,
            true,
            64,
            16,
        ),
        64,
        "preconditioned raw single-flight keeps the existing runtime-queue bound"
    );
}

#[test]
fn runtime_async_submission_capacity_publishes_prior_cursor_on_channel_error_expected() {
    let (_tmp, mut durability) = runtime_durability_for_ordered_completion_test();
    let (_request_tx, completion_tx) = install_test_barrier_worker(&mut durability);
    durability.runtime_durability_timing_enabled = true;
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = false;
    durability.state.next_group_id = 1 + RUNTIME_BARRIER_QUEUE_CAPACITY as u64;
    durability.next_completion_group_id = 1;
    for _ in 0..RUNTIME_BARRIER_QUEUE_CAPACITY {
        durability
            .in_flight_submitted_at
            .push_back(RuntimeTimingStart::capture_always());
    }
    completion_tx
        .try_send(timed_barrier_completion_for_test(1, Ok(())))
        .expect("send first channel completion");
    completion_tx
        .try_send(timed_barrier_completion_for_test(
            2,
            Err(DcqError::HardStop("test ordered completion failure")),
        ))
        .expect("send failed channel completion");

    let err = durability
        .ensure_async_submission_capacity()
        .expect_err("failed completion must surface on pressure path");

    assert!(matches!(
        err,
        DcqError::HardStop("test ordered completion failure")
    ));
    assert_eq!(durability.ready_commits.len(), 1);
    assert_eq!(durability.ready_commits[0].committed_group_id, 1);
    assert_eq!(durability.next_completion_group_id, 2);
    assert_eq!(durability.state.committed_end_bytes, DATA_START as u64 + 1);
    assert_eq!(durability.state.raw_disposition_seq_next, 1);
    assert!(durability.ordered_completions.is_empty());
    assert_eq!(
        durability.in_flight_submitted_at.len(),
        RUNTIME_BARRIER_QUEUE_CAPACITY - 1
    );
}

#[test]
fn runtime_async_submission_capacity_preserves_channel_completion_when_ready_ring_full_expected() {
    let (_tmp, mut durability) = runtime_durability_for_ordered_completion_test();
    let (_request_tx, completion_tx) = install_test_barrier_worker(&mut durability);
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = false;
    durability.state.next_group_id = 1 + RUNTIME_BARRIER_QUEUE_CAPACITY as u64;
    durability.next_completion_group_id = 1;
    for _ in 0..RUNTIME_BARRIER_QUEUE_CAPACITY {
        durability
            .in_flight_submitted_at
            .push_back(RuntimeTimingStart::disabled());
    }
    while durability.ready_commits.len() < durability.ready_commits.capacity() {
        let group_id = 10_000 + durability.ready_commits.len() as u64;
        durability
            .ready_commits
            .push_back(commit_completion_for_test(group_id));
    }
    completion_tx
        .try_send(barrier_completion_for_test(1, Ok(())))
        .expect("send channel completion");
    let state_before = durability.state();
    let next_completion_before = durability.next_completion_group_id;

    let err = durability
        .ensure_async_submission_capacity()
        .expect_err("full ready commit ring must not drop channel completion");

    assert!(matches!(
        err,
        DcqError::ResourceExhausted(
            "RAW_BARRIER_READY_COMMIT_RING_STARVED: runtime ready commit queue would grow"
        )
    ));
    assert_eq!(durability.state(), state_before);
    assert_eq!(durability.next_completion_group_id, next_completion_before);
    assert_eq!(durability.ordered_completions.len(), 1);
    assert_eq!(
        durability
            .ordered_completions
            .front()
            .expect("preserved ordered completion")
            .submitted
            .group_id,
        1
    );
    assert_eq!(
        durability.in_flight_submitted_at.len(),
        RUNTIME_BARRIER_QUEUE_CAPACITY
    );
}

#[test]
fn runtime_async_submission_capacity_surfaces_failed_channel_completion_when_ready_ring_full_expected(
) {
    let (_tmp, mut durability) = runtime_durability_for_ordered_completion_test();
    let (_request_tx, completion_tx) = install_test_barrier_worker(&mut durability);
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = false;
    durability.state.next_group_id = 1 + RUNTIME_BARRIER_QUEUE_CAPACITY as u64;
    durability.next_completion_group_id = 1;
    for _ in 0..RUNTIME_BARRIER_QUEUE_CAPACITY {
        durability
            .in_flight_submitted_at
            .push_back(RuntimeTimingStart::disabled());
    }
    while durability.ready_commits.len() < durability.ready_commits.capacity() {
        let group_id = 10_000 + durability.ready_commits.len() as u64;
        durability
            .ready_commits
            .push_back(commit_completion_for_test(group_id));
    }
    completion_tx
        .try_send(barrier_completion_for_test(
            1,
            Err(DcqError::HardStop("test ordered completion failure")),
        ))
        .expect("send failed channel completion");
    let state_before = durability.state();
    let next_completion_before = durability.next_completion_group_id;

    let err = durability
        .ensure_async_submission_capacity()
        .expect_err("failed completion must beat ready-ring pressure");

    assert!(matches!(
        err,
        DcqError::HardStop("test ordered completion failure")
    ));
    assert_eq!(durability.state(), state_before);
    assert_eq!(durability.next_completion_group_id, next_completion_before);
    assert!(durability.ordered_completions.is_empty());
    assert_eq!(
        durability.in_flight_submitted_at.len(),
        RUNTIME_BARRIER_QUEUE_CAPACITY
    );
}

#[test]
fn runtime_async_submission_capacity_surfaces_failed_queued_completion_when_ready_ring_full_expected(
) {
    let (_tmp, mut durability) = runtime_durability_for_ordered_completion_test();
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = false;
    durability.state.next_group_id = 1 + RUNTIME_BARRIER_QUEUE_CAPACITY as u64;
    durability.next_completion_group_id = 1;
    for _ in 0..RUNTIME_BARRIER_QUEUE_CAPACITY {
        durability
            .in_flight_submitted_at
            .push_back(RuntimeTimingStart::disabled());
    }
    while durability.ready_commits.len() < durability.ready_commits.capacity() {
        let group_id = 10_000 + durability.ready_commits.len() as u64;
        durability
            .ready_commits
            .push_back(commit_completion_for_test(group_id));
    }
    durability
        .ordered_completions
        .push_back(barrier_completion_for_test(
            1,
            Err(DcqError::HardStop("test ordered completion failure")),
        ));
    let state_before = durability.state();
    let next_completion_before = durability.next_completion_group_id;

    let err = durability
        .ensure_async_submission_capacity()
        .expect_err("queued failed completion must beat ready-ring pressure");

    assert!(matches!(
        err,
        DcqError::HardStop("test ordered completion failure")
    ));
    assert_eq!(durability.state(), state_before);
    assert_eq!(durability.next_completion_group_id, next_completion_before);
    assert!(durability.ordered_completions.is_empty());
    assert_eq!(
        durability.in_flight_submitted_at.len(),
        RUNTIME_BARRIER_QUEUE_CAPACITY
    );
}
