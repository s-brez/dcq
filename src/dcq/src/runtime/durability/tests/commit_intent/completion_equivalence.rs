use super::*;

#[derive(Debug, Clone, Copy)]
enum Delivery {
    Poll,
    Pressure,
    Wait,
}

const FAILED: &str = "second barrier failed";
const ORDER: &str = "runtime barrier completion order violated per-partition group order";

#[test]
fn completion_equivalence_preserves_only_the_contiguous_successful_prefix() {
    // Three groups expose both a valid prefix and a success behind the fault.
    for timed in [false, true] {
        for queued in [0, 1, 3] {
            for delivery in [Delivery::Poll, Delivery::Pressure, Delivery::Wait] {
                for (groups, failure) in [
                    ([1, 2, 3], None),
                    ([1, 2, 3], Some(FAILED)),
                    ([1, 1, 2], Some(ORDER)),
                    ([1, 3, 2], Some(ORDER)),
                ] {
                    check_prefix(timed, queued, delivery, groups, failure);
                }
            }
        }
    }
}

fn check_prefix(
    timed: bool,
    queued: usize,
    delivery: Delivery,
    groups: [u64; 3],
    failure: Option<&str>,
) {
    let (_tmp, mut writer) = runtime_durability_for_ordered_completion_test();
    let (_, tx) = install_test_barrier_worker(&mut writer);
    writer.runtime_durability_timing_enabled = timed;
    writer.barrier_queue_capacity = 3;
    writer.state.next_group_id = 4;
    for (index, group) in groups.into_iter().enumerate() {
        let result = if failure == Some(FAILED) && group == 2 {
            Err(DcqError::HardStop(FAILED))
        } else {
            Ok(())
        };
        let mut event = if timed {
            timed_barrier_completion_for_test(group, result)
        } else {
            barrier_completion_for_test(group, result)
        };
        // Distinct monotonic values expose crossed and stale cursor fields.
        event.submitted.committed_candidate_seq = group * 3;
        event.submitted.candidate_disposition_seq_next = group * 2;
        event.submitted.committed_replay_seq_next = group;
        event.submitted.raw_disposition_seq_next = group * 4;
        writer.in_flight_submitted_at.push_back(event.completed_at);
        if index < queued {
            writer.ordered_completions.push_back(event);
        } else {
            tx.try_send(event).unwrap();
        }
    }
    // A lost result must fail the wait instead of blocking the test.
    drop(tx);
    let mut out = Vec::new();
    let mut target = None;
    let result = match delivery {
        Delivery::Poll => writer.poll_completed_commits_into(&mut out).map(|_| ()),
        Delivery::Pressure => writer.ensure_async_submission_capacity(),
        Delivery::Wait => writer.wait_for_commit_group(3).map(|c| target = Some(c)),
    };
    let error = match result {
        Ok(()) => None,
        Err(DcqError::HardStop(reason)) => Some(reason),
        Err(err) => panic!("unexpected result: {err}"),
    };
    assert_eq!(
        error, failure,
        "{delivery:?} {groups:?} queued={queued} timed={timed}"
    );
    let last = if failure.is_some() { 1 } else { 3 };
    let state = writer.state();
    assert_eq!(writer.next_completion_group_id, last + 1);
    assert_eq!(state.committed_end_bytes, DATA_START as u64 + last);
    assert_eq!(state.committed_candidate_seq, last * 3);
    assert_eq!(state.candidate_disposition_seq_next, last * 2);
    assert_eq!(state.committed_replay_seq_next, last);
    assert_eq!(state.raw_disposition_seq_next, last * 4);
    assert_eq!(writer.in_flight_submitted_at.len() as u64, 3 - last);
    assert_eq!(writer.async_submission_slots_remaining(), last);

    out.extend(writer.ready_commits.drain(..));
    out.extend(target);
    assert_eq!(out.len() as u64, last);
    for (group, c) in (1..=last).zip(&out) {
        assert_eq!(c.committed_group_id, group);
        assert_eq!(c.committed_block_bytes, 1);
        assert_eq!(c.committed_end_bytes, DATA_START as u64 + group);
        assert_eq!(c.committed_candidate_seq, group * 3);
        assert_eq!(c.candidate_disposition_seq_next, group * 2);
        assert_eq!(c.committed_replay_seq_next, group);
        assert_eq!(c.raw_disposition_seq_next, group * 4);
    }
    if failure.is_some() {
        assert!(matches!(
            writer.poll_completed_commits_into(&mut out),
            Err(DcqError::HardStop(ORDER))
        ));
        assert_eq!(writer.state(), state);
        assert_eq!(writer.next_completion_group_id, 2);
        assert_eq!(writer.in_flight_submitted_at.len(), 2);
        assert_eq!(out.len(), 1);
    }
}

#[test]
fn completion_equivalence_one_ready_slot_and_small_poll_budgets() {
    for queued in [false, true] {
        let (_tmp, mut writer) = runtime_durability_for_ordered_completion_test();
        let (_, tx) = install_test_barrier_worker(&mut writer);
        writer.barrier_queue_capacity = 3;
        writer.state.next_group_id = 4;
        writer.ready_commits = std::collections::VecDeque::with_capacity(1);
        for group in 1..=3 {
            let event = barrier_completion_for_test(group, Ok(()));
            writer.in_flight_submitted_at.push_back(event.completed_at);
            if queued {
                writer.ordered_completions.push_back(event);
            } else {
                tx.try_send(event).unwrap();
            }
        }
        assert!(matches!(
            writer.ensure_async_submission_capacity(),
            Err(DcqError::ResourceExhausted(_))
        ));
        assert_eq!(writer.next_completion_group_id, 2);
        assert_eq!(writer.ready_commits.len(), 1);
        assert_eq!(
            writer
                .ordered_completions
                .front()
                .unwrap()
                .submitted
                .group_id,
            2
        );
        let mut out = Vec::with_capacity(1);
        for group in 1..=3 {
            let before = writer.state();
            assert_eq!(
                writer
                    .poll_completed_commits_into_bounded(&mut out, 0)
                    .unwrap(),
                0
            );
            assert_eq!(writer.state(), before);
            assert!(out.is_empty());
            assert_eq!(
                writer
                    .poll_completed_commits_into_bounded(&mut out, 1)
                    .unwrap(),
                1
            );
            assert_eq!(out.pop().unwrap().committed_group_id, group);
            assert_eq!(writer.state().raw_disposition_seq_next, group);
            assert_eq!(writer.in_flight_submitted_at.len() as u64, 3 - group);
        }
        assert_eq!(writer.poll_completed_commits_into(&mut out).unwrap(), 0);
        assert!(out.is_empty());
    }
}

#[test]
fn completion_equivalence_overflow_cannot_reach_the_worker() {
    let (_tmp, mut writer) = runtime_durability_for_ordered_completion_test();
    let (_, requests, _tx) = install_test_barrier_worker_with_receiver(&mut writer);
    writer.state.next_group_id = u64::MAX;
    writer.next_completion_group_id = u64::MAX;
    let before = writer.state();
    assert!(matches!(
        writer.submit_raw_payload_async(b"last"),
        Err(DcqError::HardStop("committed_group_id overflow"))
    ));
    assert_eq!(writer.state(), before);
    assert!(writer.pending_barrier_requests.is_empty());
    assert!(writer.in_flight_submitted_at.is_empty());
    assert!(requests.is_empty());
}
