use super::*;

#[test]
fn only_pre_submission_capacity_pressure_is_retryable() {
    let (request_tx, _request_rx) =
        barrier_channel::bounded::<RuntimeBarrierRequest>(RUNTIME_BARRIER_QUEUE_CAPACITY);
    let (_completion_tx, completion_rx) =
        barrier_channel::bounded::<RuntimeBarrierCompletion>(RUNTIME_BARRIER_QUEUE_CAPACITY);
    for group_id in 1..=RUNTIME_BARRIER_QUEUE_CAPACITY as u64 {
        request_tx
            .try_send(RuntimeBarrierRequest {
                operation: prepared_operation_for_test(group_id),
                submitted: submitted_commit_for_test(group_id),
                submitted_at: RuntimeTimingStart::capture(),
                residence_started_at: RuntimeTimingStart::capture_always(),
                deadline_started_at: RuntimeTimingStart::capture(),
                deadline_budget_ns: 0,
            })
            .expect("prefill barrier submission ring");
    }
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
        enqueue_deadline_budget_ns: 0,
    };
    let err = worker
        .submit(
            prepared_operation_for_test(10_000),
            submitted_commit_for_test(10_000),
        )
        .expect_err("the worker rejected an actual submission");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert!(worker.ensure_not_failed().is_err());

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
    let (request_tx, _request_rx) =
        barrier_channel::bounded::<RuntimeBarrierRequest>(RUNTIME_BARRIER_QUEUE_CAPACITY);
    let (_completion_tx, completion_rx) =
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
    durability.next_completion_group_id = 1;
    durability.state.next_group_id = 1 + RUNTIME_BARRIER_QUEUE_CAPACITY as u64;
    let err = durability
        .ensure_async_submission_capacity()
        .expect_err("saturated in-flight barrier capacity must be retryable");
    assert!(matches!(
        err,
        DcqError::BarrierPressure(crate::BarrierPressure::InFlight)
    ));
}

#[test]
fn ordered_barrier_release_never_exposes_a_partial_fence() {
    // Two adjacent groups force the producer/worker interleaving. A
    // one-slot ring also forces failure immediately before publication.
    for capacity in [2, 1] {
        let (request_tx, requests) = barrier_channel::bounded(capacity);
        let (release_tx, releases) = barrier_channel::bounded(1);
        let (_completion_tx, completion_rx) = barrier_channel::bounded(2);
        let worker = RuntimeBarrierWorker {
            release_tx: Some(release_tx),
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

        let start = RuntimeTimingStart::capture_always();
        let staged = [1_u64, 2].into_iter().map(|group| {
            if group == 2 {
                assert_eq!(requests.len(), 1);
                assert!(matches!(
                    releases.try_recv(),
                    Err(barrier_channel::TryRecvError::Empty)
                ));
            }
            RuntimeBarrierRequest {
                operation: prepared_operation_for_test(group),
                submitted: submitted_commit_for_test(group),
                submitted_at: start,
                residence_started_at: start,
                deadline_started_at: start,
                deadline_budget_ns: 60_000_000_000,
            }
        });
        let result = worker.submit_ordered_release(staged);
        if capacity == 1 {
            assert!(matches!(result, Err(DcqError::HardStop(_))));
            assert!(releases.is_empty() && worker.ensure_not_failed().is_err());
            assert_eq!(requests.len(), 1);
            drop(worker);
            assert!(matches!(
                releases.try_recv(),
                Err(barrier_channel::TryRecvError::Disconnected)
            ));
            continue;
        }
        result.unwrap();
        let count = releases.try_recv().unwrap();
        let mut pending = Vec::with_capacity(2);
        assert_eq!(count, 2);
        assert!(!RuntimeBarrierWorker::take_ordered_release(
            &requests,
            1,
            2,
            &mut pending
        ));
        assert!(pending.is_empty());
        assert!(RuntimeBarrierWorker::take_ordered_release(
            &requests,
            count,
            2,
            &mut pending
        ));
        for diagnostic in [0, 4_000_000] {
            assert_eq!(
                RuntimeBarrierWorker::gather_open_batch(
                    true,
                    &requests,
                    &mut pending,
                    16,
                    diagnostic,
                    2_000_000,
                    4_000_000,
                ),
                (0, 0)
            );
        }
        assert!(requests.is_empty());
        assert_eq!(
            RuntimeBarrierWorker::coalescible_prefix_len(
                &pending,
                2,
                RuntimeTimingStart::capture_always(),
            ),
            2
        );
        assert!(pending
            .iter()
            .all(|r| r.deadline_started_at.instant_or_now() == start.instant_or_now()));
    }
}
