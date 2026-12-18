use super::*;

// One record isolates the transition between standby, the first copy and
// the first marker. A second group could conceal a late header update.
#[test]
fn first_mapped_write_activates_the_selected_raw_segment_before_sealing() {
    use crate::SegmentState::{Active, Prepared};
    let (_tmp, mut raw) = runtime_durability_for_ordered_completion_test();
    let (_other, standby) = runtime_durability_for_ordered_completion_test();
    let path = raw.segment_path.clone();
    let original = crate::read_segment_header(&path).unwrap();
    assert_eq!(original.segment_state, Prepared);
    assert!(raw.stage_raw_payload_into_open_block(&[0; 2048]).is_err());
    assert_eq!(crate::read_segment_header(&path).unwrap(), original);
    raw.stage_raw_payload_into_open_block(b"first").unwrap();
    let mut expected = original;
    expected.segment_state = Active;
    assert_eq!(crate::read_segment_header(&path).unwrap(), expected);
    assert_eq!(raw.state().committed_end_bytes, DATA_START as u64);
    let pending = raw.flush_open_raw_block_async().unwrap();
    raw.wait_for_commit_group(pending.group_id).unwrap();
    drop(raw);
    assert_eq!(crate::read_segment_header(&path).unwrap(), expected);
    assert_eq!(
        crate::newest_parseable_commit_marker(&path)
            .unwrap()
            .unwrap()
            .committed_group_id,
        pending.group_id
    );
    assert_eq!(
        crate::read_segment_header(&standby.segment_path)
            .unwrap()
            .segment_state,
        Prepared
    );
}

#[test]
fn first_mapped_write_activates_the_candidate_before_its_first_marker() {
    // A single normalized record crosses the candidate activation boundary.
    let (_tmp, mut candidate, path) =
        candidate_appender_for_replay_admission_test(test_append_limits(), 0);
    let mut expected = crate::read_segment_header(&path).unwrap();
    assert_eq!(expected.segment_state, crate::SegmentState::Prepared);
    expected.segment_state = crate::SegmentState::Active;
    candidate
        .commit_normalized_dbn_payload(&test_dbn_record(0, 1, 1, 1))
        .unwrap();
    assert_eq!(crate::read_segment_header(&path).unwrap(), expected);
    assert_eq!(candidate.state().committed_candidate_seq, 1);
}

#[test]
fn runtime_single_flight_conveyor_holds_one_pending_target_behind_active_fence_expected() {
    let _ = first_group_and_queued_pair();
}

#[test]
fn runtime_single_flight_conveyor_age_cap_bounds_partial_after_active_fence_expected() {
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
    durability.preconditioned_single_flight_conveyor = false;
    durability.barrier_max_coalesce = 4;
    durability.commit_intent_max_residence_ns = 1_000_000;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "first single-flight leader should still issue immediately"
    );
    let second = durability
        .submit_raw_payload_async(b"second")
        .expect("submit second async raw payload");
    let third = durability
        .submit_raw_payload_async(b"third")
        .expect("submit third async raw payload");
    assert_eq!(durability.pending_barrier_requests.len(), 2);

    let mut observed = Vec::new();
    poll_runtime_commit_completion_with_test_deadline(
        &mut durability,
        &mut observed,
        first.group_id,
    );
    assert!(
        observed
            .iter()
            .any(|completion| completion.committed_group_id == first.group_id),
        "first immediate single-flight fence should complete"
    );
    assert_eq!(
        durability.pending_barrier_requests.len(),
        2,
        "age-cap bounded partial cohort should stay local while residence has slack"
    );
    let fresh_residence_start = RuntimeTimingStart::capture_always();
    for pending in &mut durability.pending_barrier_requests {
        pending.submitted_at = fresh_residence_start;
        pending.residence_started_at = fresh_residence_start;
    }
    assert!(
        !durability.has_barrier_issue_progress(),
        "bounded partial cohort should not advertise issue-ready progress before age cap"
    );
    assert!(
        !durability.has_pending_barrier_issue_work(),
        "bounded partial cohort should not create raw maintenance work before age cap"
    );

    let aged_at = RuntimeTimingStart::capture_offset_ago(Duration::from_millis(2));
    let pending = durability
        .pending_barrier_requests
        .front_mut()
        .expect("partial cohort should remain pending until age cap");
    pending.submitted_at = aged_at;
    pending.residence_started_at = aged_at;
    assert!(
        !durability.has_barrier_issue_progress(),
        "age-capped partial cohort should not advertise hot issue-ready progress"
    );
    assert!(
        !durability.has_pending_barrier_issue_work(),
        "age-capped partial cohort should not create hot raw maintenance work"
    );
    assert_eq!(
        durability
            .flush_pending_commit_intents_if_age_cap_due()
            .expect("age cap should release the bounded partial cohort"),
        2
    );
    assert!(durability.pending_barrier_requests.is_empty());

    let mut completions = Vec::new();
    for target in [second.group_id, third.group_id] {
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
    assert_eq!(
        second_completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::OldestAgeCap.code()
    );
    assert_eq!(
        second_completion
            .timing
            .commit_intent_pending_count_at_flush,
        2
    );
    assert_eq!(
        second_completion.timing.commit_intent_missing_target_groups,
        2
    );
}

#[test]
fn runtime_single_flight_conveyor_waits_for_target_after_active_fence_expected() {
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
    durability.preconditioned_single_flight_conveyor = false;
    durability.barrier_max_coalesce = 4;
    durability.barrier_worker.deadline_budget_ns = 60_000_000_000;
    durability.commit_intent_max_residence_ns = 0;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    assert!(durability.pending_barrier_requests.is_empty());

    let second = durability
        .submit_raw_payload_async(b"second")
        .expect("submit second async raw payload");
    let third = durability
        .submit_raw_payload_async(b"third")
        .expect("submit third async raw payload");
    assert_eq!(durability.pending_barrier_requests.len(), 2);

    let mut observed = Vec::new();
    poll_runtime_commit_completion_with_test_deadline(
        &mut durability,
        &mut observed,
        first.group_id,
    );
    assert!(
        observed
            .iter()
            .any(|completion| completion.committed_group_id == first.group_id),
        "first immediate single-flight fence should complete"
    );
    assert_eq!(
        durability.pending_barrier_requests.len(),
        2,
        "active-fence completion alone must not release a partial ready cohort"
    );

    // An unregistered worker may fence the first send before the next one
    // arrives. Queue the complete cohort before the worker starts receiving.
    let segment = PreparedBarrierSegmentFile::open(&prepared.path).expect("reopen segment");
    let (sender, requests, results) = install_test_barrier_worker_with_receiver(&mut durability);
    durability.barrier_worker.deadline_budget_ns = 60_000_000_000;
    drop(sender);

    let fourth = durability
        .submit_raw_payload_async(b"fourth")
        .expect("submit fourth async raw payload");
    assert_eq!(
        durability.pending_barrier_requests.len(),
        3,
        "below-target ready cohort should remain local"
    );
    let fifth = durability
        .submit_raw_payload_async(b"fifth")
        .expect("submit fifth async raw payload");
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "ready cohort should release when the configured target is reached"
    );

    assert_eq!(requests.len(), 4);
    let worker = &mut durability.barrier_worker;
    let progress = durability.commit_progress.clone();
    let failed = worker.failed.clone();
    let reason = worker.failed_reason.clone();
    let pairs = worker.coalesced_pairs.clone();
    let phase = worker.phase_state.clone();
    worker.join_handle = Some(std::thread::spawn(move || {
        RuntimeBarrierWorker::run_worker_loop(
            segment,
            None,
            requests,
            results,
            progress,
            failed,
            reason,
            pairs,
            Arc::new(AtomicU64::new(0)),
            phase,
            4,
            4,
            0,
            0,
            0,
            0,
        );
    }));

    let mut completions = Vec::new();
    for target in [second, third, fourth, fifth] {
        completions.push(
            durability
                .wait_for_commit_group(target.group_id)
                .expect("wait target-covered raw payload"),
        );
    }

    // Release all four as before. The fourth target shares the active
    // marker's slot until the first three have a physical receipt.
    assert_eq!(completions.len(), 4);
    for (completion, covered) in completions.into_iter().zip([3, 3, 3, 1]) {
        assert_eq!(completion.timing.barrier_groups_covered_by_fence, covered);
        assert_eq!(completion.timing.commit_intent_pending_count_at_flush, 4);
        assert_eq!(completion.timing.commit_intent_missing_target_groups, 0);
    }
}

// Queue nine followers before the first receipt arrives.
// Hold the ordered receipt separately from the worker's physical result.
#[test]
fn single_flight_expired_follower_stays_unissued_after_leader_receipt() {
    for budget in [1, 10] {
        check_single_flight_expired_follower(true, budget);
    }
}

#[test]
fn single_flight_expired_follower_stays_unissued_when_leader_receipt_already_waits() {
    for budget in [1, 10] {
        check_single_flight_expired_follower(false, budget);
    }
}

fn check_single_flight_expired_follower(poll_before_receipt: bool, budget: usize) {
    let (_directory, mut appender) = runtime_durability_for_ordered_completion_test();
    let (_sender, requests, completions) = install_test_barrier_worker_with_receiver(&mut appender);
    appender.single_flight_conveyor = true;
    appender.preconditioned_single_flight_conveyor = false;
    appender.barrier_max_coalesce = 16;
    appender.barrier_worker.deadline_budget_ns = 60_000_000_000;
    appender.barrier_deadline_guard_ns = 30_000_000_000;
    appender.commit_intent_max_residence_ns = 0;
    let first = appender.submit_raw_payload_async(b"leader").unwrap();
    let leader = requests.try_recv().unwrap();
    let mut charged = 0;
    for group_id in 2..=10 {
        let pending = appender.submit_raw_payload_async(b"follower").unwrap();
        assert_eq!(pending.group_id, group_id);
        charged += pending.submitted_block_bytes;
    }
    assert_eq!(appender.in_flight_commit_count(), 10);
    assert_eq!(appender.pending_commit_intent_count(), 9);
    let copied = (budget == 10)
        .then(|| super::super::runtime_raw_pending::fill(&mut appender, 42, false).unwrap());
    let origin = RuntimeTimingStart::capture_offset_ago(Duration::from_secs(61));
    for request in &mut appender.pending_barrier_requests {
        request.deadline_started_at = origin;
    }
    let mut observed = Vec::new();
    let expiry = poll_before_receipt.then(|| {
        assert!(matches!(
            appender.poll_completed_commits_into_bounded(&mut observed, 1),
            Err(DcqError::HardStop(_))
        ));
        assert!(requests.is_empty() && observed.is_empty());
        let cut = appender.commit_failure_snapshot()["first_follower_expiry"].clone();
        assert_eq!(cut["first_pending_group"], 2);
        assert_eq!(cut["worker_completion_queue"], 0);
        assert_eq!(cut["in_flight"], 10);
        cut
    });

    completions
        .try_send(RuntimeBarrierCompletion {
            submitted: leader.submitted,
            ..barrier_completion_for_test(1, Ok(()))
        })
        .unwrap();
    let result = appender.poll_completed_commits_into_bounded(&mut observed, budget);
    assert!(requests.is_empty(), "a late receipt released expired work");
    assert_eq!(
        result.expect("the consumer must receive the proven prefix"),
        1
    );
    assert!(matches!(
        appender.poll_completed_commits_into_bounded(&mut observed, budget),
        Err(DcqError::HardStop(_))
    ));
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].committed_group_id, first.group_id);
    assert!(matches!(
        appender.flush_pending_commit_intents(),
        Err(DcqError::HardStop(_))
    ));
    assert_eq!(appender.async_submission_slots_remaining(), 0);
    assert!(matches!(
        appender.stage_raw_payload_into_open_block(b"after stop"),
        Err(DcqError::HardStop(_))
    ));
    if let Some(copied) = copied {
        assert!(matches!(
            appender.finish_raw_payload_pending_stage(copied),
            Err(DcqError::HardStop(_))
        ));
        assert_eq!(appender.open_raw_block_record_count(), 0);
    } else {
        assert!(appender.open_raw_block.is_none());
        assert!(matches!(
            appender.submit_raw_payload_async(b"after stop"),
            Err(DcqError::HardStop(_))
        ));
    }
    assert!(requests.is_empty());
    let state = appender.state();
    assert_eq!(state.committed_end_bytes, first.barrier_submitted_end_bytes);
    assert_eq!(
        state.barrier_submitted_end_bytes - state.committed_end_bytes,
        charged
    );
    assert_eq!(appender.in_flight_commit_count(), 9);
    assert_eq!(appender.pending_commit_intent_count(), 9);
    if let Some(expiry) = expiry {
        assert_eq!(
            appender.commit_failure_snapshot()["first_follower_expiry"],
            expiry
        );
    }
}

// Use the real sealed submission rollback. A nanosecond cannot span
// request preparation and local dispatch on the Linux monotonic clock.
#[cfg(target_os = "linux")]
#[test]
fn expired_first_local_release_blocks_admission_after_withdrawal() {
    let (_directory, mut appender) = runtime_durability_for_ordered_completion_test();
    let (_sender, requests, _completions) =
        install_test_barrier_worker_with_receiver(&mut appender);
    appender.single_flight_conveyor = true;
    appender.preconditioned_single_flight_conveyor = false;
    appender.barrier_worker.deadline_budget_ns = 1;
    let before = appender.state().barrier_submitted_end_bytes;
    let first = appender.submit_raw_payload_async(b"first").unwrap_err();
    assert!(matches!(first, DcqError::HardStop(_)));
    assert!(requests.is_empty());
    assert_eq!(appender.pending_commit_intent_count(), 0);
    assert_eq!(appender.in_flight_commit_count(), 0);
    appender.barrier_worker.deadline_budget_ns = 60_000_000_000;
    assert!(matches!(
        appender.poll_completed_commits_into(&mut Vec::new()),
        Err(DcqError::HardStop(_))
    ));
    assert!(matches!(
        appender.submit_raw_payload_async(b"after stop"),
        Err(DcqError::HardStop(_))
    ));
    assert!(requests.is_empty());
    assert_eq!(appender.state().barrier_submitted_end_bytes, before);
    assert_eq!(appender.async_submission_slots_remaining(), 0);
    assert!(matches!(
        appender.stage_raw_payload_into_open_block(b"after withdrawal"),
        Err(DcqError::HardStop(_))
    ));
    assert!(appender.open_raw_block.is_none());
    assert!(matches!(
        super::super::runtime_raw_pending::fill(&mut appender, 42, false),
        Err(RuntimeRawPayloadStageFillError::Stage(DcqError::HardStop(
            _
        )))
    ));
    assert!(appender.open_raw_block.is_none());
    let snapshot = appender.commit_failure_snapshot();
    assert!(snapshot.get("first_follower_expiry").is_none());
    assert_eq!(
        snapshot["first_local_release_expiry"]["first_pending_group"],
        1
    );
    assert_eq!(
        snapshot["first_local_release_expiry"]["issued_not_pending"],
        0
    );
}

// Two groups isolate the ordering between one dispatched fence and its queued successor.
#[test]
fn single_flight_issue_guard_preserves_fence_origin_and_observes_prior_result() {
    for mode in [
        "bounded_poll",
        "submit",
        "worker_failure",
        "missing_completion",
        "receipt_waiting",
        "issue_poll_failure",
        "explicit_flush_failure",
        "early_issue_failure",
        "untimed_flush_failure",
        "send_failure",
        "synchronous_wait",
    ] {
        let (_directory, mut appender) = runtime_durability_for_ordered_completion_test();
        let (_sender, requests, completions) =
            install_test_barrier_worker_with_receiver(&mut appender);
        appender.single_flight_conveyor = true;
        appender.preconditioned_single_flight_conveyor = false;
        appender.barrier_max_coalesce = 16;
        appender.barrier_worker.deadline_budget_ns = 60_000_000_000;
        appender.barrier_deadline_guard_ns = 30_000_000_000;
        appender.commit_intent_max_residence_ns = 0;
        appender.submit_raw_payload_async(b"one").unwrap();
        let leader = requests.try_recv().unwrap();
        appender.submit_raw_payload_async(b"two").unwrap();
        let origin = RuntimeTimingStart::capture_offset_ago(Duration::from_secs(45));
        appender
            .pending_barrier_requests
            .front_mut()
            .unwrap()
            .deadline_started_at = origin;
        let mut observed = Vec::new();
        if mode == "synchronous_wait" {
            let request = appender.pending_barrier_requests.front_mut().unwrap();
            request.deadline_started_at = RuntimeTimingStart::capture_always();
            request.deadline_budget_ns = 10_000_000;
            // Disconnect a stalled fixture even if the implementation used an unbounded receive.
            let (finish, cleanup) = std::sync::mpsc::channel::<()>();
            let worker = std::thread::spawn(move || {
                let _ = cleanup.recv_timeout(Duration::from_secs(1));
                drop(completions);
            });
            let result = appender.wait_for_commit_group(2);
            drop(finish);
            worker.join().unwrap();
            assert!(matches!(result, Err(DcqError::HardStop("single-flight commit missed its fence-start deadline waiting for the prior group"))));
            assert!(requests.is_empty());
            continue;
        }
        if mode == "missing_completion" {
            assert_eq!(
                appender
                    .poll_completed_commits_into_bounded(&mut observed, 1)
                    .unwrap(),
                0
            );
            assert!(requests.is_empty());
            appender
                .pending_barrier_requests
                .front_mut()
                .unwrap()
                .deadline_started_at =
                RuntimeTimingStart::capture_offset_ago(Duration::from_secs(61));
            assert!(matches!(appender.poll_completed_commits_into_bounded(&mut observed, 1),
                Err(DcqError::HardStop("single-flight commit missed its fence-start deadline waiting for the prior group"))));
            assert!(requests.is_empty());
            let cut = &appender.commit_failure_snapshot()["first_follower_expiry"];
            assert_eq!(cut["worker_completion_queue"], 0);
            assert_eq!(cut["ordered_buffer"], 0);
            assert_eq!(cut["next_ordered_group"], 1);
            assert_eq!(cut["first_pending_group"], 2);
            continue;
        }
        let result = if mode.ends_with("failure") {
            Err(DcqError::HardStop(
                "device barrier missed its start deadline",
            ))
        } else {
            Ok(())
        };
        completions
            .try_send(RuntimeBarrierCompletion {
                submitted: leader.submitted,
                ..barrier_completion_for_test(1, result)
            })
            .unwrap();
        if mode == "receipt_waiting" {
            appender
                .pending_barrier_requests
                .front_mut()
                .unwrap()
                .deadline_started_at =
                RuntimeTimingStart::capture_offset_ago(Duration::from_secs(61));
            assert!(matches!(appender.flush_pending_commit_intents(),
                Err(DcqError::HardStop("single-flight commit missed its fence-start deadline waiting for the prior group"))));
            let terminal = appender.commit_failure_snapshot();
            let cut = &terminal["first_follower_expiry"];
            assert_eq!(cut["worker_completion_queue"], 1);
            assert_eq!(cut["ordered_buffer"], 0);
            assert_eq!(cut["first_pending_group"], 2);
            assert_eq!(cut["next_ordered_group"], 1);
            assert_eq!(cut["issued_not_pending"], 1);
            assert!(
                cut["decision_age_ns"].as_u64().unwrap()
                    > cut["deadline_budget_ns"].as_u64().unwrap()
            );
            assert_eq!(terminal["worker_completion_queue"], 0);
            assert_eq!(terminal["ordered_buffer"], 1);
            assert_eq!(terminal["next_ordered_group"], 1);
            assert!(appender.flush_pending_commit_intents().is_err());
            assert_eq!(
                &appender.commit_failure_snapshot()["first_follower_expiry"],
                cut
            );
            assert!(requests.is_empty());
            continue;
        }
        if mode.ends_with("failure") {
            appender
                .barrier_worker
                .failed
                .store(true, Ordering::Release);
            let request = appender.pending_barrier_requests.front_mut().unwrap();
            request.deadline_started_at =
                RuntimeTimingStart::capture_offset_ago(Duration::from_secs(61));
            if mode == "early_issue_failure" {
                request.deadline_started_at = RuntimeTimingStart::capture_always();
            } else if mode == "untimed_flush_failure" {
                request.deadline_budget_ns = 0;
            }
            let result = match mode {
                "issue_poll_failure" | "early_issue_failure" => appender
                    .flush_pending_commit_intents_if_issue_ready()
                    .map(|_| ()),
                "explicit_flush_failure" | "untimed_flush_failure" => {
                    appender.flush_pending_commit_intents().map(|_| ())
                }
                "send_failure" => {
                    appender.single_flight_conveyor = false;
                    appender.flush_pending_commit_intents().map(|_| ())
                }
                _ => appender.submit_raw_payload_async(b"three").map(|_| ()),
            };
            if matches!(mode, "issue_poll_failure" | "early_issue_failure") {
                assert!(result.is_ok());
                assert_eq!(appender.pending_barrier_requests.len(), 1);
                assert_eq!(appender.ordered_completions.len(), 1);
                assert!(appender.ordered_completions[0].result.is_err());
                assert!(matches!(
                    appender.poll_completed_commits_into_bounded(&mut observed, 1),
                    Err(DcqError::HardStop(
                        "device barrier missed its start deadline"
                    ))
                ));
                assert_eq!(appender.next_completion_group_id, 1);
                assert!(requests.is_empty());
                continue;
            }
            assert!(matches!(
                result,
                Err(DcqError::HardStop(
                    "device barrier missed its start deadline"
                ))
            ));
            assert_eq!(appender.next_completion_group_id, 1);
            assert!(requests.is_empty());
            continue;
        }
        if mode == "submit" {
            appender.submit_raw_payload_async(b"three").unwrap();
        }
        assert_eq!(
            appender
                .poll_completed_commits_into_bounded(&mut observed, 1)
                .unwrap(),
            1
        );
        assert_eq!(observed[0].committed_group_id, 1);
        let next = requests.try_recv().unwrap();
        assert_eq!(next.submitted.group_id, 2);
        assert_eq!(
            next.deadline_started_at.instant_or_now(),
            origin.instant_or_now()
        );
        assert_eq!(next.deadline_budget_ns, 60_000_000_000);
        assert_eq!(appender.next_completion_group_id, 2);
        assert!(requests.is_empty());
    }
}

// Three groups isolate the bounded poll between an ordered success, an error, and a local follower.
#[test]
fn bounded_poll_delivers_ordered_predecessors_before_a_queued_fence_timeout() {
    for (single_flight, bound) in [(true, 1), (true, 2), (false, 1), (false, 2)] {
        let (_tmp, mut appender) = runtime_durability_for_ordered_completion_test();
        let (_, requests, completions) = install_test_barrier_worker_with_receiver(&mut appender);
        appender.single_flight_conveyor = false;
        appender.commit_intent_batching = false;
        appender.barrier_worker.deadline_budget_ns = 60_000_000_000;
        appender.submit_raw_payload_async(b"one").unwrap();
        appender.submit_raw_payload_async(b"two").unwrap();
        appender.single_flight_conveyor = single_flight;
        appender.commit_intent_batching = true;
        appender.barrier_max_coalesce = 16;
        appender.preconditioned_single_flight_conveyor = false;
        appender.commit_intent_max_residence_ns = 0;
        appender.submit_raw_payload_async(b"three").unwrap();
        appender
            .pending_barrier_requests
            .front_mut()
            .unwrap()
            .deadline_started_at = RuntimeTimingStart::capture_offset_ago(Duration::from_secs(61));
        for result in [Ok(()), Err(DcqError::HardStop("device fence failed"))] {
            let request = requests.try_recv().unwrap();
            completions
                .try_send(RuntimeBarrierCompletion {
                    submitted: request.submitted,
                    ..barrier_completion_for_test(request.submitted.group_id, result)
                })
                .unwrap();
        }
        let mut observed = Vec::new();
        appender
            .barrier_worker
            .failed
            .store(true, Ordering::Release);
        assert_eq!(
            appender
                .poll_completed_commits_into_bounded(&mut observed, 0)
                .unwrap(),
            0
        );
        if bound == 1 {
            assert_eq!(
                appender
                    .poll_completed_commits_into_bounded(&mut observed, 1)
                    .unwrap(),
                1
            );
        }
        assert!(matches!(
            appender.poll_completed_commits_into_bounded(&mut observed, bound),
            Err(DcqError::HardStop("device fence failed"))
        ));
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].committed_group_id, 1);
        assert_eq!(appender.next_completion_group_id, 2);
        assert!(requests.is_empty());
    }
}

#[test]
fn issue_only_service_preserves_a_prior_failure_for_ordered_containment() {
    let (_tmp, mut appender) = runtime_durability_for_ordered_completion_test();
    let (_, requests, completions) = install_test_barrier_worker_with_receiver(&mut appender);
    appender.single_flight_conveyor = false;
    appender.commit_intent_batching = false;
    appender.submit_raw_payload_async(b"one").unwrap();
    appender.submit_raw_payload_async(b"two").unwrap();
    appender.single_flight_conveyor = true;
    appender.commit_intent_batching = true;
    appender.barrier_max_coalesce = 16;
    appender.submit_raw_payload_async(b"three").unwrap();
    for result in [Ok(()), Err(DcqError::HardStop("device fence failed"))] {
        let request = requests.try_recv().unwrap();
        completions
            .try_send(RuntimeBarrierCompletion {
                submitted: request.submitted,
                ..barrier_completion_for_test(request.submitted.group_id, result)
            })
            .unwrap();
    }
    appender
        .barrier_worker
        .failed
        .store(true, Ordering::Release);

    assert_eq!(
        appender
            .flush_pending_commit_intents_if_issue_ready()
            .unwrap(),
        0
    );
    assert_eq!(appender.pending_barrier_requests.len(), 1);
    assert_eq!(appender.ordered_completions.len(), 2);
    assert!(appender.ordered_completions[1].result.is_err());

    let mut observed = Vec::new();
    assert_eq!(
        appender
            .poll_completed_commits_into_bounded(&mut observed, 1)
            .unwrap(),
        1
    );
    assert_eq!(observed[0].committed_group_id, 1);
    assert!(matches!(
        appender.poll_completed_commits_into_bounded(&mut observed, 1),
        Err(DcqError::HardStop("device fence failed"))
    ));
    assert_eq!(appender.next_completion_group_id, 2);
    assert!(requests.is_empty());
}

// A single request fills the entire ordered ring at the smallest supported capacity.
#[test]
fn waiting_with_one_ordered_slot_delivers_the_physical_result() {
    for failed in [false, true] {
        let (_tmp, mut appender) = runtime_durability_for_ordered_completion_test();
        let (_, requests, completions) = install_test_barrier_worker_with_receiver(&mut appender);
        appender.ordered_completions = VecDeque::with_capacity(1);
        appender.barrier_queue_capacity = 1;
        appender.single_flight_conveyor = false;
        appender.commit_intent_batching = false;
        let submitted = appender.submit_raw_payload_async(b"one").unwrap();
        let request = requests.try_recv().unwrap();
        let result = if failed {
            Err(DcqError::HardStop("original disk failure"))
        } else {
            Ok(())
        };
        completions
            .try_send(RuntimeBarrierCompletion {
                submitted: request.submitted,
                ..barrier_completion_for_test(submitted.group_id, result)
            })
            .unwrap();
        let actual = appender.wait_for_commit_group(submitted.group_id);
        if failed {
            assert!(matches!(
                actual,
                Err(DcqError::HardStop("original disk failure"))
            ));
        } else {
            assert_eq!(actual.unwrap().committed_group_id, submitted.group_id);
        }
    }
}

// Two overlapping writes isolate the scheduling decision on the poll that retires the leader.
// Offset only the local residence clock. The original mapped deadline must stay unchanged.
#[cfg(target_os = "linux")]
#[test]
fn bounded_poll_releases_aged_mapped_follower_after_ordered_success_expected() {
    use crate::barrier::write_deadline::{MappedWriteClock, SelectedFile, WriteClock};
    use std::os::unix::fs::MetadataExt;
    use std::time::Instant;

    for (measured, aged, late_fill, failed) in [
        (true, false, false, false),
        (true, true, false, true),
        (true, true, false, false),
        (false, true, false, false),
        (true, false, true, false),
        (true, false, true, true),
    ] {
        let (_directory, mut appender) = runtime_durability_for_ordered_completion_test();
        let (_, requests, completions) = install_test_barrier_worker_with_receiver(&mut appender);
        let (release_tx, releases) = barrier_channel::bounded(1);
        appender.barrier_worker.release_tx = Some(release_tx);
        let header = crate::read_segment_header(&appender.segment_path).unwrap();
        let file = SelectedFile {
            inode: std::fs::metadata(&appender.segment_path).unwrap().ino(),
            file_id: header.file_id,
            generation: header.segment_gen,
        };
        let clock = Arc::new(WriteClock::with_empty_prefix_for_test(
            Duration::from_secs(60),
            measured,
        ));
        clock.select(file).unwrap();
        let map = MappedWriteClock::new(clock.clone(), file).unwrap();
        map.set_capacity(8).unwrap();
        appender.mapped_segment.writes = Some(map);
        appender.single_flight_conveyor = true;
        appender.preconditioned_single_flight_conveyor = false;
        appender.barrier_max_coalesce = 16;
        appender.barrier_deadline_guard_ns = 2_000_000;
        appender.commit_intent_max_residence_ns = 4_000_000;
        appender.submit_raw_payload_async(b"leader").unwrap();
        assert_eq!(releases.try_recv(), Ok(1));
        let first = requests.try_recv().unwrap();
        let writes = first.submitted.writes.unwrap();
        if late_fill {
            // Keep the physical clock live before starting the next fill.
            // The comparison below also checks the exact origin even if
            // the test runner preempts this thread after the second seal.
            std::thread::sleep(Duration::from_millis(6));
        }
        appender.submit_raw_payload_async(b"follower").unwrap();
        let follower = appender.pending_barrier_requests.front_mut().unwrap();
        let second = follower.submitted.writes.unwrap();
        assert_eq!(second.origin, writes.origin);
        assert_eq!(second.deadline, writes.deadline);
        if aged {
            follower.residence_started_at =
                RuntimeTimingStart::capture_offset_ago(Duration::from_millis(5));
        } else if late_fill {
            let follower = appender.pending_barrier_requests.front().unwrap();
            let eligibility = appender.commit_intent_eligibility_start(follower);
            assert_eq!(eligibility.instant_or_now(), writes.origin);
            assert!(eligibility.duration_until_ns(follower.residence_started_at) >= 4_000_000);
            // Exercise the production release predicates at the original
            // clock. Restore the live request before submitting it.
            let at =
                |ns| RuntimeTimingStart::from_instant(writes.origin + Duration::from_nanos(ns));
            let follower = appender.pending_barrier_requests.front_mut().unwrap();
            let original = (follower.residence_started_at, follower.deadline_budget_ns);
            follower.residence_started_at = at(42_000_000);
            follower.deadline_budget_ns = 48_424_000;
            let follower = appender.pending_barrier_requests.front().unwrap();
            assert_eq!(follower.deadline_started_at.instant_or_now(), writes.origin);
            assert!(appender.commit_intent_age_due_at(follower, at(43_000_000)));
            assert!(!appender.commit_intent_deadline_due_at(follower, at(43_000_000)));
            assert!(!appender.commit_intent_deadline_due_at(follower, at(46_423_999)));
            assert!(appender.commit_intent_deadline_due_at(follower, at(46_424_000)));
            let follower = appender.pending_barrier_requests.front_mut().unwrap();
            (follower.residence_started_at, follower.deadline_budget_ns) = original;
        } else {
            // Keep the slack case independent of host scheduling while the test runs.
            appender.commit_intent_max_residence_ns = 30_000_000_000;
        }
        let mut observed = Vec::new();
        assert_eq!(
            appender
                .poll_completed_commits_into_bounded(&mut observed, 1)
                .unwrap(),
            0
        );
        assert!(requests.is_empty());
        let result = if failed {
            clock.fail();
            Err(DcqError::HardStop("leader failed"))
        } else {
            clock
                .start_fence(writes, writes.deadline, Instant::now)
                .unwrap();
            clock.finish_fence(writes, Instant::now()).unwrap();
            Ok(())
        };
        completions
            .try_send(RuntimeBarrierCompletion {
                submitted: first.submitted,
                ..barrier_completion_for_test(1, result)
            })
            .unwrap();
        assert_eq!(
            appender
                .poll_completed_commits_into_bounded(&mut observed, 0)
                .unwrap(),
            0
        );
        assert!(requests.is_empty());
        let result = appender.poll_completed_commits_into_bounded(&mut observed, 1);
        if failed {
            assert!(matches!(result, Err(DcqError::HardStop("leader failed"))));
            assert!(observed.is_empty() && requests.is_empty());
            assert_eq!(appender.next_completion_group_id, 1);
            continue;
        }
        assert_eq!(result.unwrap(), 1);
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].committed_group_id, 1);
        assert_eq!(appender.next_completion_group_id, 2);
        if aged || late_fill {
            assert_eq!(releases.try_recv(), Ok(1));
            let sent = requests
                .try_recv()
                .expect("aged follower must issue on the leader poll");
            assert_eq!(sent.submitted.group_id, 2);
            assert_eq!(
                sent.submitted.timing.commit_intent_flush_reason_code,
                RuntimeCommitIntentFlushReason::OldestAgeCap.code()
            );
            assert_eq!(sent.submitted.writes, Some(second));
            assert_eq!(sent.deadline_started_at.instant_or_now(), second.origin);
            assert_eq!(sent.deadline_budget_ns, 60_000_000_000);
            assert!(appender.pending_barrier_requests.is_empty());
            // The next two groups share one fence. A poll may consume just
            // the first, leaving the final follower behind the second.
            appender.barrier_max_coalesce = 2;
            appender.submit_raw_payload_async(b"three").unwrap();
            appender.submit_raw_payload_async(b"four").unwrap();
            clock
                .start_fence(second, second.deadline, Instant::now)
                .unwrap();
            clock.finish_fence(second, Instant::now()).unwrap();
            completions
                .try_send(RuntimeBarrierCompletion {
                    submitted: sent.submitted,
                    ..barrier_completion_for_test(2, Ok(()))
                })
                .unwrap();
            assert_eq!(
                appender
                    .poll_completed_commits_into_bounded(&mut observed, 1)
                    .unwrap(),
                1
            );
            let count = releases.try_recv().unwrap();
            assert_eq!(count, 2);
            let mut pending = Vec::with_capacity(2);
            assert!(RuntimeBarrierWorker::take_ordered_release(
                &requests,
                count,
                2,
                &mut pending
            ));
            assert_eq!(
                RuntimeBarrierWorker::coalescible_prefix_len(
                    &pending,
                    2,
                    RuntimeTimingStart::capture_always(),
                ),
                2
            );
            let [three, four] = pending[..] else {
                panic!("split mapped release")
            };
            let pair = three
                .submitted
                .writes
                .unwrap()
                .append(four.submitted.writes.unwrap())
                .unwrap();
            appender.submit_raw_payload_async(b"five").unwrap();
            let last = appender.pending_barrier_requests.front_mut().unwrap();
            last.residence_started_at =
                RuntimeTimingStart::capture_offset_ago(Duration::from_millis(5));
            let five = last.submitted.writes.unwrap();
            clock
                .start_fence(pair, pair.deadline, Instant::now)
                .unwrap();
            clock.finish_fence(pair, Instant::now()).unwrap();
            for predecessor in [three, four] {
                completions
                    .try_send(RuntimeBarrierCompletion {
                        submitted: predecessor.submitted,
                        ..barrier_completion_for_test(predecessor.submitted.group_id, Ok(()))
                    })
                    .unwrap();
            }
            assert_eq!(
                appender
                    .poll_completed_commits_into_bounded(&mut observed, 1)
                    .unwrap(),
                1
            );
            assert!(requests.is_empty());
            assert_eq!(observed.last().unwrap().committed_group_id, 3);
            assert_eq!(
                appender
                    .poll_completed_commits_into_bounded(&mut observed, 1)
                    .unwrap(),
                1
            );
            assert_eq!(observed.last().unwrap().committed_group_id, 4);
            assert_eq!(releases.try_recv(), Ok(1));
            let sent = requests.try_recv().unwrap();
            assert_eq!(sent.submitted.group_id, 5);
            assert_eq!(sent.submitted.writes, Some(five));
            assert_eq!(sent.deadline_started_at.instant_or_now(), five.origin);
        } else {
            assert_eq!(appender.pending_barrier_requests.len(), 1);
        }
        assert!(requests.is_empty() && releases.is_empty());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn direct_mapped_stage_reports_the_preceding_physical_failure() {
    use crate::barrier::write_deadline::{MappedWriteClock, SelectedFile, WriteClock};
    use std::os::unix::fs::MetadataExt;
    let (_tmp, mut appender) = runtime_durability_for_ordered_completion_test();
    let (_, requests, completions) = install_test_barrier_worker_with_receiver(&mut appender);
    let header = crate::read_segment_header(&appender.segment_path).unwrap();
    let file = SelectedFile {
        inode: std::fs::metadata(&appender.segment_path).unwrap().ino(),
        file_id: header.file_id,
        generation: header.segment_gen,
    };
    let clock = Arc::new(WriteClock::new(Duration::from_secs(30)));
    appender.commit_intent_batching = false;
    appender.single_flight_conveyor = false;
    appender.submit_raw_payload_async(b"one").unwrap();
    let request = requests.try_recv().unwrap();
    clock.select(file).unwrap();
    let mapping = MappedWriteClock::new(clock.clone(), file).unwrap();
    mapping.set_capacity(8).unwrap();
    appender.mapped_segment.writes = Some(mapping);
    clock.fail();
    completions
        .try_send(RuntimeBarrierCompletion {
            submitted: request.submitted,
            ..barrier_completion_for_test(1, Err(DcqError::HardStop("original disk failure")))
        })
        .unwrap();
    assert!(matches!(
        appender.stage_raw_payload_into_open_block(b"two"),
        Err(DcqError::HardStop("original disk failure"))
    ));
    assert_eq!(appender.next_completion_group_id, 1);
}

fn first_group_and_queued_pair() -> (tempfile::TempDir, PathBuf, u64) {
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
    durability.barrier_max_coalesce = 16;
    durability.commit_intent_max_residence_ns = 0;

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    assert_eq!(first.group_id, 1);
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "first single-flight target should issue immediately when no fence is active"
    );

    let second = durability
        .submit_raw_payload_async(b"second")
        .expect("submit second async raw payload");
    let third = durability
        .submit_raw_payload_async(b"third")
        .expect("submit third async raw payload");
    assert_eq!(second.group_id, 2);
    assert_eq!(third.group_id, 3);
    assert_eq!(
        durability.pending_barrier_requests.len(),
        2,
        "new contiguous targets should stay in one local pending target behind the active fence"
    );

    let mut observed = Vec::new();
    poll_runtime_commit_completion_with_test_deadline(&mut durability, &mut observed, 1);
    let first_completion = observed
        .iter()
        .copied()
        .find(|completion| completion.committed_group_id == 1)
        .expect("first single-flight completion");
    assert_eq!(
        first_completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::SingleFlightLeader.code()
    );
    assert!(
        durability.pending_barrier_requests.is_empty(),
        "no-deadline single-flight ready cohorts should issue when the active fence advances"
    );

    let second_completion = durability
        .wait_for_commit_group(second.group_id)
        .expect("wait second raw payload");
    let third_completion = durability
        .wait_for_commit_group(third.group_id)
        .expect("wait third raw payload");

    assert_eq!(
        second_completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::SingleFlightReady.code()
    );
    assert_eq!(
        third_completion.timing.commit_intent_flush_reason_code,
        RuntimeCommitIntentFlushReason::SingleFlightReady.code()
    );
    assert_eq!(
        second_completion
            .timing
            .commit_intent_pending_count_at_flush,
        2
    );
    assert_eq!(
        third_completion.timing.commit_intent_pending_count_at_flush,
        2
    );
    drop(durability);
    (tmp, prepared.path, second.barrier_submitted_end_bytes)
}

// Three groups are the first nonempty prefix followed by an even release.
// Invalidate only the CRC in the last slot, as at CP-011. A completed
// predecessor must still be readable through the production recovery scan.
#[test]
fn torn_marker_after_even_release_preserves_the_acknowledged_raw_prefix() {
    use crate::constants::{
        COMMIT_MARKER_CRC32C_OFFSET, COMMIT_MARKER_SLOT_BYTES, SEGMENT_HEADER_BYTES,
    };
    let (_tmp, path, second_end) = first_group_and_queued_pair();
    let scan = || {
        crate::recovery::recover_segment_with_config(
            &path,
            crate::recovery::RecoveryScanConfig::default(),
        )
        .unwrap()
    };
    let complete = scan();
    assert_eq!(complete.committed_group_id, 3);
    assert_eq!(complete.raw_record_range, Some(0..3));
    let mut bytes = std::fs::read(&path).unwrap();
    let crc = SEGMENT_HEADER_BYTES + COMMIT_MARKER_SLOT_BYTES + COMMIT_MARKER_CRC32C_OFFSET;
    bytes[crc] ^= 1;
    // Truncating a mapped segment is invalid on Windows. Tear only the CRC byte.
    use std::io::{Seek, SeekFrom, Write};
    let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.seek(SeekFrom::Start(crc as u64)).unwrap();
    file.write_all(&bytes[crc..=crc]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let prior = scan();
    assert_eq!(prior.committed_group_id, 2);
    assert_eq!(prior.durable_committed_end_bytes, second_end);
    assert_eq!(prior.raw_record_range, Some(0..2));
}
