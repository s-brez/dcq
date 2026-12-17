use super::*;

#[test]
fn runtime_ordered_completion_untimed_batch_advances_contiguous_cursor_expected() {
    let (_tmp, mut durability) = runtime_durability_for_ordered_completion_test();
    durability.runtime_durability_timing_enabled = false;
    durability.state.next_group_id = 4;
    for group_id in 1..=3 {
        durability
            .ordered_completions
            .push_back(barrier_completion_for_test(group_id, Ok(())));
        durability
            .in_flight_submitted_at
            .push_back(RuntimeTimingStart::disabled());
    }

    let mut completions = Vec::new();
    let advanced = durability
        .poll_completed_commits_into_bounded(&mut completions, 3)
        .expect("advance untimed ordered completions");

    assert_eq!(advanced, 3);
    assert_eq!(completions.len(), 3);
    assert_eq!(durability.next_completion_group_id, 4);
    assert_eq!(durability.state.committed_end_bytes, DATA_START as u64 + 3);
    assert_eq!(durability.state.raw_disposition_seq_next, 3);
    assert!(durability.ordered_completions.is_empty());
    assert!(durability.in_flight_submitted_at.is_empty());
    for (index, completion) in completions.iter().enumerate() {
        assert_eq!(completion.committed_group_id, index as u64 + 1);
        assert_eq!(completion.committed_block_bytes, 1);
        assert_eq!(completion.timing.ordered_cursor_advance_ns, 0);
        assert_eq!(completion.timing.completion_observation_lag_ns, 0);
    }
}

#[test]
fn runtime_ordered_completion_untimed_batch_publishes_prior_cursor_on_error_expected() {
    let (_tmp, mut durability) = runtime_durability_for_ordered_completion_test();
    durability.runtime_durability_timing_enabled = false;
    durability.state.next_group_id = 3;
    durability
        .ordered_completions
        .push_back(barrier_completion_for_test(1, Ok(())));
    durability
        .ordered_completions
        .push_back(barrier_completion_for_test(
            2,
            Err(DcqError::HardStop("test ordered completion failure")),
        ));
    durability
        .in_flight_submitted_at
        .push_back(RuntimeTimingStart::disabled());
    durability
        .in_flight_submitted_at
        .push_back(RuntimeTimingStart::disabled());

    let mut completions = Vec::new();
    let err = durability
        .poll_completed_commits_into_bounded(&mut completions, 2)
        .expect_err("failed completion must surface");

    assert!(matches!(
        err,
        DcqError::HardStop("test ordered completion failure")
    ));
    assert_eq!(completions.len(), 1);
    assert_eq!(completions[0].committed_group_id, 1);
    assert_eq!(durability.next_completion_group_id, 2);
    assert_eq!(durability.state.committed_end_bytes, DATA_START as u64 + 1);
    assert_eq!(durability.state.raw_disposition_seq_next, 1);
    assert!(durability.ordered_completions.is_empty());
    assert_eq!(durability.in_flight_submitted_at.len(), 1);
}

#[test]
fn runtime_ordered_completion_out_of_order_does_not_advance_cursor_expected() {
    let (_tmp, mut durability) = runtime_durability_for_ordered_completion_test();
    durability.runtime_durability_timing_enabled = false;
    durability.state.next_group_id = 3;
    durability
        .ordered_completions
        .push_back(barrier_completion_for_test(2, Ok(())));
    durability
        .in_flight_submitted_at
        .push_back(RuntimeTimingStart::disabled());

    let mut completions = Vec::new();
    let err = durability
        .poll_completed_commits_into_bounded(&mut completions, 1)
        .expect_err("out-of-order completion must fail closed");

    assert!(matches!(
        err,
        DcqError::HardStop("runtime barrier completion order violated per-partition group order")
    ));
    assert!(completions.is_empty());
    assert_eq!(durability.next_completion_group_id, 1);
    assert_eq!(durability.state.committed_end_bytes, DATA_START as u64);
    assert_eq!(durability.state.raw_disposition_seq_next, 0);
    assert_eq!(durability.ordered_completions.len(), 1);
    assert_eq!(durability.in_flight_submitted_at.len(), 1);
}

#[test]
fn runtime_ordered_completion_partial_advance_publishes_prior_cursor_on_later_order_error_expected()
{
    let (_tmp, mut durability) = runtime_durability_for_ordered_completion_test();
    durability.runtime_durability_timing_enabled = false;
    durability.state.next_group_id = 4;
    durability
        .ordered_completions
        .push_back(barrier_completion_for_test(1, Ok(())));
    durability
        .ordered_completions
        .push_back(barrier_completion_for_test(3, Ok(())));
    durability
        .in_flight_submitted_at
        .push_back(RuntimeTimingStart::disabled());
    durability
        .in_flight_submitted_at
        .push_back(RuntimeTimingStart::disabled());

    let mut completions = Vec::new();
    let err = durability
        .poll_completed_commits_into_bounded(&mut completions, 2)
        .expect_err("later out-of-order completion must fail closed after prior advance");

    assert!(matches!(
        err,
        DcqError::HardStop("runtime barrier completion order violated per-partition group order")
    ));
    assert_eq!(completions.len(), 1);
    assert_eq!(completions[0].committed_group_id, 1);
    assert_eq!(durability.next_completion_group_id, 2);
    assert_eq!(durability.state.committed_end_bytes, DATA_START as u64 + 1);
    assert_eq!(durability.state.raw_disposition_seq_next, 1);
    assert_eq!(durability.ordered_completions.len(), 1);
    assert_eq!(
        durability
            .ordered_completions
            .front()
            .expect("queued out-of-order completion")
            .submitted
            .group_id,
        3
    );
    assert_eq!(durability.in_flight_submitted_at.len(), 1);
}

#[test]
fn bounded_completion_progress_hint_surfaces_failed_channel_completion_expected() {
    let (_tmp, mut durability) = runtime_durability_for_ordered_completion_test();
    let (_request_tx, completion_tx) = install_test_barrier_worker(&mut durability);
    durability.runtime_durability_timing_enabled = false;
    durability.state.next_group_id = 2;
    durability.next_completion_group_id = 1;
    durability
        .in_flight_submitted_at
        .push_back(RuntimeTimingStart::disabled());
    completion_tx
        .try_send(barrier_completion_for_test(
            1,
            Err(DcqError::HardStop("test ordered completion failure")),
        ))
        .expect("send failed channel completion");

    assert!(
        durability.bounded_completion_poll_progress_available_nonblocking(),
        "queued failed completions must not be hidden by success-progress hints"
    );

    let mut completions = Vec::new();
    let err = durability
        .poll_completed_commits_into_bounded(&mut completions, 1)
        .expect_err("failed completion must surface through bounded poll");

    assert!(matches!(
        err,
        DcqError::HardStop("test ordered completion failure")
    ));
    assert!(completions.is_empty());
    assert_eq!(durability.next_completion_group_id, 1);
    assert_eq!(durability.state.committed_end_bytes, DATA_START as u64);
    assert!(durability.ordered_completions.is_empty());
    assert_eq!(durability.in_flight_submitted_at.len(), 1);
}

#[test]
fn bounded_completion_empty_poll_skip_equivalence_ignores_nonprogress_depth_expected() {
    let base = RuntimeDurabilityCompletionPollToken {
        ready_commits_len: 0,
        ordered_completions_len: 0,
        completion_or_failure_may_be_observable: false,
        commit_progress_snapshot_missed: false,
        unobserved_commit_progress_available: false,
        next_completion_group_id: 7,
        committed_end_bytes: 4096,
        in_flight_commit_count: 2,
        pending_barrier_requests_len: 1,
        pending_barrier_front_end_bytes: 8192,
        writeback_completed_end_bytes: 4096,
        barrier_issue_progress: false,
        pending_barrier_issue_poll_due: false,
    };
    let mut volatile_depth_changed = base;
    volatile_depth_changed.in_flight_commit_count = 5;
    volatile_depth_changed.pending_barrier_requests_len = 3;
    assert!(
        volatile_depth_changed.empty_poll_skip_equivalent(base),
        "depth churn alone does not make a bounded completion poll productive"
    );

    let mut writeback_advanced = base;
    writeback_advanced.writeback_completed_end_bytes = 8192;
    assert!(
        !writeback_advanced.empty_poll_skip_equivalent(base),
        "writeback readiness movement must force a real readiness check"
    );

    let mut snapshot_missed = base;
    snapshot_missed.commit_progress_snapshot_missed = true;
    assert!(
        snapshot_missed.completion_observation_available(),
        "snapshot misses must still allow completion observation"
    );
    assert!(
        !snapshot_missed.empty_poll_no_progress_observed(),
        "nonblocking snapshot misses are unknown, not no-progress hints"
    );
    assert!(!snapshot_missed.empty_poll_skip_equivalent(base));

    let mut completion_observable = base;
    completion_observable.completion_or_failure_may_be_observable = true;
    assert!(completion_observable.progress_available());
    assert!(completion_observable.completion_observation_available());
    assert!(!completion_observable.empty_poll_skip_equivalent(base));

    let mut issue_work_only = base;
    issue_work_only.pending_barrier_issue_poll_due = true;
    assert!(issue_work_only.progress_available());
    assert!(
        !issue_work_only.completion_observation_available(),
        "barrier issue work is not completed durability observation"
    );
}
