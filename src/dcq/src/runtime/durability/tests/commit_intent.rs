use super::*;
#[path = "commit_intent/completion_equivalence.rs"]
mod completion_equivalence;
#[path = "commit_intent/raw_flush_pending.rs"]
mod raw_flush_pending;
#[path = "commit_intent/ready_commit_ring.rs"]
mod ready_commit_ring;
#[path = "commit_intent/runtime_async_submission.rs"]
mod runtime_async_submission;
#[path = "commit_intent/runtime_barrier_ring.rs"]
mod runtime_barrier_ring;
#[path = "commit_intent/runtime_commit_intent.rs"]
mod runtime_commit_intent;
#[path = "commit_intent/runtime_ordered_completion.rs"]
mod runtime_ordered_completion;
#[path = "commit_intent/runtime_preconditioned_single.rs"]
mod runtime_preconditioned_single;
#[path = "commit_intent/runtime_single_flight.rs"]
mod runtime_single_flight;
#[path = "commit_intent/staged_raw_commit.rs"]
mod staged_raw_commit;
#[path = "commit_intent/staging_equivalence.rs"]
mod staging_equivalence;

const RUNTIME_COMMIT_COMPLETION_TEST_TIMEOUT: Duration = Duration::from_secs(5);

fn poll_runtime_commit_completion_with_test_deadline(
    durability: &mut RuntimeDurabilityAppender,
    completions: &mut Vec<RuntimeDurabilityCommitCompletion>,
    target_group_id: u64,
) {
    let deadline = std::time::Instant::now() + RUNTIME_COMMIT_COMPLETION_TEST_TIMEOUT;
    loop {
        durability
            .poll_completed_commits_into(completions)
            .unwrap_or_else(|error| panic!("poll runtime commit group {target_group_id}: {error}"));
        if completions
            .iter()
            .any(|completion| completion.committed_group_id == target_group_id)
        {
            return;
        }
        if std::time::Instant::now() >= deadline {
            let (committed_group_id, committed_end_bytes) =
                durability.commit_progress.snapshot_acquire();
            panic!(
                "runtime commit group {target_group_id} did not complete within {:?}\ncommitted_group_id={committed_group_id}, committed_end_bytes={committed_end_bytes}, pending_commit_intents={}, in_flight_commits={}, worker_health={:?}, worker_phase={:?}",
                RUNTIME_COMMIT_COMPLETION_TEST_TIMEOUT,
                durability.pending_barrier_requests.len(),
                durability.in_flight_commit_count(),
                durability.barrier_worker.ensure_not_failed(),
                durability.barrier_worker.in_flight_phase_snapshot(),
            );
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn commit_completion_for_test(group_id: u64) -> RuntimeDurabilityCommitCompletion {
    RuntimeDurabilityCommitCompletion {
        committed_group_id: group_id,
        committed_end_bytes: DATA_START as u64 + group_id,
        committed_block_bytes: 1,
        committed_candidate_seq: 0,
        candidate_disposition_seq_next: 0,
        committed_replay_seq_next: 0,
        raw_disposition_seq_next: group_id,
        timing: RuntimeDurabilityCommitTiming::default(),
    }
}

fn runtime_durability_for_ordered_completion_test() -> (tempfile::TempDir, RuntimeDurabilityAppender)
{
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
    let durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");
    (tmp, durability)
}

fn install_test_barrier_worker(
    durability: &mut RuntimeDurabilityAppender,
) -> (
    barrier_channel::Sender<RuntimeBarrierRequest>,
    barrier_channel::Sender<RuntimeBarrierCompletion>,
) {
    let (request_tx, _request_rx, completion_tx) =
        install_test_barrier_worker_with_receiver(durability);
    (request_tx, completion_tx)
}

fn install_test_barrier_worker_with_receiver(
    durability: &mut RuntimeDurabilityAppender,
) -> (
    barrier_channel::Sender<RuntimeBarrierRequest>,
    barrier_channel::Receiver<RuntimeBarrierRequest>,
    barrier_channel::Sender<RuntimeBarrierCompletion>,
) {
    let (request_tx, request_rx) =
        barrier_channel::bounded::<RuntimeBarrierRequest>(RUNTIME_BARRIER_QUEUE_CAPACITY);
    let (completion_tx, completion_rx) =
        barrier_channel::bounded::<RuntimeBarrierCompletion>(RUNTIME_BARRIER_QUEUE_CAPACITY);
    durability.barrier_worker = RuntimeBarrierWorker {
        release_tx: None,
        request_tx: Some(request_tx.clone()),
        completion_rx,
        join_handle: None,
        failed: Arc::new(AtomicBool::new(false)),
        failed_reason: Arc::new(AtomicU8::new(RuntimeBarrierWorker::FAILED_REASON_NONE)),
        coalesced_pairs: Arc::new(AtomicU64::new(0)),
        phase_state: Arc::new(PreparedBarrierPhaseState::new(false)),
        deadline_budget_ns: 0,
        enqueue_deadline_budget_ns: 0,
    };
    (request_tx, request_rx, completion_tx)
}

fn barrier_completion_for_test(group_id: u64, result: Result<()>) -> RuntimeBarrierCompletion {
    RuntimeBarrierCompletion {
        submitted: submitted_commit_for_test(group_id),
        result,
        timing: RuntimeDurabilityCommitTiming::default(),
        completed_at: RuntimeTimingStart::disabled(),
    }
}

fn timed_barrier_completion_for_test(
    group_id: u64,
    result: Result<()>,
) -> RuntimeBarrierCompletion {
    RuntimeBarrierCompletion {
        completed_at: RuntimeTimingStart::capture_always(),
        ..barrier_completion_for_test(group_id, result)
    }
}

#[test]
fn storage_onset_close_preserves_peer_errors_and_excludes_an_unsettled_writer() {
    let (_tmp_a, mut a) = runtime_durability_for_ordered_completion_test();
    let (_tmp_b, mut b) = runtime_durability_for_ordered_completion_test();
    let (_, requests_a, results_a) = install_test_barrier_worker_with_receiver(&mut a);
    let (_, requests_b, results_b) = install_test_barrier_worker_with_receiver(&mut b);
    let (release, stall) = std::sync::mpsc::channel();
    b.barrier_worker.join_handle = Some(std::thread::spawn(move || {
        let _ = stall.recv_timeout(RUNTIME_COMMIT_COMPLETION_TEST_TIMEOUT);
    }));
    results_a
        .try_send(barrier_completion_for_test(
            1,
            Err(DcqError::HardStop("first fixture fence")),
        ))
        .unwrap();
    results_b
        .try_send(barrier_completion_for_test(
            2,
            Err(DcqError::HardStop("second fixture fence")),
        ))
        .unwrap();
    a.stop_diagnostic_dispatch();
    b.stop_diagnostic_dispatch();
    let mut errors = Vec::new();
    let mut observe =
        |g: u64, _end: u64, r: Result<()>| errors.push((g, r.unwrap_err().to_string()));
    assert!(a.poll_diagnostic_close(&mut observe).unwrap());
    assert!(!b.poll_diagnostic_close(&mut observe).unwrap());
    assert_eq!(errors.len(), 2);
    assert!(errors[0].0 == 1 && errors[0].1.contains("first fixture fence"));
    assert!(errors[1].0 == 2 && errors[1].1.contains("second fixture fence"));
    assert!(requests_a.try_recv().is_err() && requests_b.try_recv().is_err());
    release.send(()).unwrap();
    let cutoff = std::time::Instant::now() + RUNTIME_COMMIT_COMPLETION_TEST_TIMEOUT;
    while !b
        .poll_diagnostic_close(|_, _, _| panic!("duplicate peer result"))
        .unwrap()
    {
        assert!(std::time::Instant::now() < cutoff);
        std::thread::yield_now();
    }
}
