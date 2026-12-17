use super::*;

struct PendingRingTestNormalizedBatch<'a> {
    payloads: &'a [&'a [u8]],
}

impl NormalizedDbnPayloadBatch for PendingRingTestNormalizedBatch<'_> {
    fn normalized_dbn_payload_count(&self) -> usize {
        self.payloads.len()
    }

    fn normalized_dbn_payload(&self, index: usize) -> &[u8] {
        self.payloads[index]
    }
}

// One accepted group and one rejected successor isolate the interval between
// a failed physical clock and delivery of the worker's first completion.
#[cfg(target_os = "linux")]
#[test]
fn mapped_writer_failure_before_completion_preserves_raw_and_candidate_charges() {
    use crate::barrier::write_deadline::{MappedWriteClock, SelectedFile, WriteClock};
    use std::os::unix::fs::MetadataExt;
    use std::time::{Duration, Instant};

    let mut failures = Vec::new();
    for kind in ["raw", "normalized", "replay"] {
        let (_tmp, mut writer) = if kind == "raw" {
            runtime_durability_for_ordered_completion_test()
        } else {
            let (tmp, app, _) = candidate_appender_for_replay_admission_test(
                test_append_limits(),
                if kind == "replay" { 2 } else { 0 },
            );
            (tmp, app)
        };
        let (_tx, requests, completions) = install_test_barrier_worker_with_receiver(&mut writer);
        let header = crate::read_segment_header(&writer.segment_path).unwrap();
        let file = SelectedFile {
            inode: std::fs::metadata(&writer.segment_path).unwrap().ino(),
            file_id: header.file_id,
            generation: header.segment_gen,
        };
        let limit = Duration::from_secs(30);
        let clock = Arc::new(WriteClock::with_empty_prefix_for_test(limit, false));
        clock.select(file).unwrap();
        let mapping = MappedWriteClock::new(clock.clone(), file).unwrap();
        mapping.set_capacity(8).unwrap();
        writer.mapped_segment.writes = Some(mapping);
        writer.single_flight_conveyor = false;
        writer.commit_intent_batching = false;
        let payload = test_dbn_record(0x00, 7, 42, 1);
        let payloads = [payload.as_slice()];
        let batch = PendingRingTestNormalizedBatch {
            payloads: &payloads,
        };
        let replay = replay_admit_metadata(2);
        let submit = |app: &mut RuntimeDurabilityAppender, index: usize| -> Result<()> {
            match kind {
                "raw" => {
                    app.submit_raw_payload_async(b"boundary")?;
                }
                "normalized" => {
                    app.submit_next_normalized_dbn_payload_batch_async(&batch)?;
                }
                _ => {
                    app.submit_next_replay_admission_metadata_async(
                        &replay[index],
                        index as u64 + 1,
                    )?;
                }
            }
            Ok(())
        };
        let initial = writer.state();
        submit(&mut writer, 0).unwrap();
        let sent = requests.try_recv().unwrap();
        assert!(sent.submitted.writes.is_some());
        let accepted = writer.state();
        assert!(accepted.reserved_end_bytes > initial.reserved_end_bytes);
        assert_eq!(accepted.committed_end_bytes, initial.committed_end_bytes);
        assert!(clock.overdue_or_failed(Instant::now() + limit + Duration::from_secs(1)));
        let reject = |app: &mut RuntimeDurabilityAppender| -> DcqError {
            let error = if kind == "raw" {
                match app.stage_raw_payload_into_open_block(b"second") {
                    Err(e) => e,
                    Ok(_) => panic!("stage must fail"),
                }
            } else {
                submit(app, 1).unwrap_err()
            };
            assert_eq!(app.state(), accepted);
            assert_eq!(app.in_flight_commit_count(), 1);
            assert_eq!(app.next_completion_group_id, 1);
            assert!(requests.is_empty());
            error
        };
        assert!(matches!(reject(&mut writer), DcqError::FailClosed(_)));
        let before = writer.commit_failure_snapshot();
        assert_eq!(before["worker_completion_queue"], 0);
        assert_eq!(before["physical"]["failed"], true);
        completions
            .try_send(RuntimeBarrierCompletion {
                submitted: sent.submitted,
                ..barrier_completion_for_test(1, Err(DcqError::HardStop("prior physical failure")))
            })
            .unwrap();
        assert!(matches!(
            reject(&mut writer),
            DcqError::HardStop("prior physical failure")
        ));
        failures.push((before, writer.commit_failure_snapshot()));
    }
    for (before, after) in failures {
        assert_eq!(before["physical"]["initialized"], true);
        assert_eq!(before["physical"]["pending_fill"], false);
        assert_eq!(before["physical"]["failure_origin"], "deadline_check");
        assert_eq!(after["physical"]["failure_origin"], "deadline_check");
    }
}

fn force_non_single_flight_batched_profile(durability: &mut RuntimeDurabilityAppender) {
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = true;
    durability.pending_barrier_requests =
        std::collections::VecDeque::with_capacity(durability.barrier_max_coalesce.max(1));
}

#[test]
fn raw_flush_full_pending_request_ring_releases_before_enqueue_expected() {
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
    let (request_tx, request_rx) =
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
    force_non_single_flight_batched_profile(&mut durability);
    let pending_capacity = durability.pending_barrier_requests.capacity();
    while durability.pending_barrier_requests.len() < durability.pending_barrier_requests.capacity()
    {
        let group_id = 10_000 + durability.pending_barrier_requests.len() as u64;
        durability
            .push_pending_barrier_request(barrier_request_for_test(group_id))
            .expect("seed pending barrier request");
    }

    durability
        .stage_raw_payload_into_open_block(b"pending-ring-starved")
        .expect("stage raw payload");

    let pending = durability
        .flush_open_raw_block_async()
        .expect("full but releasable local pending ring should be drained before enqueue");

    assert_eq!(pending.group_id, 1);
    assert_eq!(
        durability.pending_barrier_requests.len(),
        1,
        "pre-enqueue release must make exactly one local slot for the new commit intent"
    );
    assert_eq!(
        request_rx.len(),
        pending_capacity,
        "pre-enqueue release must submit the previous local cohort to the runtime request ring"
    );
    assert_eq!(durability.in_flight_commit_count(), 1);
}

#[test]
fn candidate_sealed_submit_full_pending_request_ring_releases_before_enqueue_expected() {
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
        RuntimeDurabilityState {
            committed_candidate_seq: 1,
            ..RuntimeDurabilityState::default()
        },
    )
    .expect("durability appender");
    let (request_tx, request_rx) =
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
    force_non_single_flight_batched_profile(&mut durability);
    let pending_capacity = durability.pending_barrier_requests.capacity();
    while durability.pending_barrier_requests.len() < pending_capacity {
        let group_id = 10_000 + durability.pending_barrier_requests.len() as u64;
        durability
            .push_pending_barrier_request(barrier_request_for_test(group_id))
            .expect("seed pending barrier request");
    }

    let metadata = replay_admit_metadata(1);
    let pending = durability
        .submit_replay_admission_metadata_batch_async(&metadata, 0)
        .expect("full but releasable candidate pending ring should drain before enqueue");

    assert_eq!(pending.group_id, 1);
    assert_eq!(
        durability.pending_barrier_requests.len(),
        1,
        "candidate submit should make one local slot for the new commit intent"
    );
    assert_eq!(
        request_rx.len(),
        pending_capacity,
        "candidate submit should release the previous local cohort to the runtime request ring"
    );
}

#[test]
fn candidate_normalized_submit_full_pending_request_ring_releases_before_enqueue_expected() {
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
    let (request_tx, request_rx) =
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
    force_non_single_flight_batched_profile(&mut durability);
    let pending_capacity = durability.pending_barrier_requests.capacity();
    while durability.pending_barrier_requests.len() < pending_capacity {
        let group_id = 20_000 + durability.pending_barrier_requests.len() as u64;
        durability
            .push_pending_barrier_request(barrier_request_for_test(group_id))
            .expect("seed pending barrier request");
    }

    let payload = test_dbn_record(0x00, 7, 42, 1);
    let payload_refs = [payload.as_slice()];
    let batch = PendingRingTestNormalizedBatch {
        payloads: &payload_refs,
    };
    let pending = durability
        .submit_next_normalized_dbn_payload_batch_async(&batch)
        .expect("full but releasable normalized candidate ring should drain before enqueue");

    assert_eq!(pending.group_id, 1);
    assert_eq!(
        durability.pending_barrier_requests.len(),
        1,
        "normalized candidate submit should make one local slot for the new commit intent"
    );
    assert_eq!(
        request_rx.len(),
        pending_capacity,
        "normalized candidate submit should release the previous local cohort"
    );
}

#[test]
fn candidate_submit_request_ring_failure_preserves_submitted_state_expected() {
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
    let (request_tx, _request_rx) = barrier_channel::bounded::<RuntimeBarrierRequest>(1);
    request_tx
        .try_send(barrier_request_for_test(99))
        .expect("seed full request ring");
    let (_completion_tx, completion_rx) = barrier_channel::bounded::<RuntimeBarrierCompletion>(1);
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
    durability.single_flight_conveyor = false;
    durability.commit_intent_batching = false;
    let state_before = durability.state();
    let submitted_candidate_seq_before = durability.submitted_candidate_seq;
    let submitted_candidate_disposition_seq_before =
        durability.submitted_candidate_disposition_seq_next;
    let submitted_replay_seq_before = durability.submitted_replay_seq;
    let submitted_raw_disposition_seq_before = durability.submitted_raw_disposition_seq_next;

    let payload = test_dbn_record(0x00, 7, 42, 1);
    let payload_refs = [payload.as_slice()];
    let batch = PendingRingTestNormalizedBatch {
        payloads: &payload_refs,
    };
    let err = durability
        .submit_next_normalized_dbn_payload_batch_async(&batch)
        .expect_err("full runtime request ring must reject candidate submit");

    assert!(matches!(
        err,
        DcqError::HardStop("RAW_BARRIER_READY_RING_STARVED: runtime barrier submission ring full")
    ));
    assert!(durability.barrier_worker.ensure_not_failed().is_err());
    assert_eq!(durability.state(), state_before);
    assert_eq!(
        durability.submitted_candidate_seq,
        submitted_candidate_seq_before
    );
    assert_eq!(
        durability.submitted_candidate_disposition_seq_next,
        submitted_candidate_disposition_seq_before
    );
    assert_eq!(durability.submitted_replay_seq, submitted_replay_seq_before);
    assert_eq!(
        durability.submitted_raw_disposition_seq_next,
        submitted_raw_disposition_seq_before
    );
}
