use super::*;

#[derive(Default)]
struct StrictNoBpSink;

impl RawCaptureSink for StrictNoBpSink {
    fn append_raw(&mut self, payload: &[u8]) -> Result<()> {
        self.append_raw_no_bp_hot_path(payload)
    }

    fn no_bp_hot_path_contract(&self) -> NoBpHotPathSinkContract {
        NoBpHotPathSinkContract::strict()
    }

    fn no_bp_hot_path_runtime_observation(&self) -> Option<NoBpHotPathRuntimeObservation> {
        Some(NoBpHotPathRuntimeObservation::default())
    }

    fn append_raw_no_bp_hot_path(&mut self, _payload: &[u8]) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct StrictNoBpSinkMissingObservation;

impl RawCaptureSink for StrictNoBpSinkMissingObservation {
    fn append_raw(&mut self, payload: &[u8]) -> Result<()> {
        self.append_raw_no_bp_hot_path(payload)
    }

    fn no_bp_hot_path_contract(&self) -> NoBpHotPathSinkContract {
        NoBpHotPathSinkContract::strict()
    }

    fn append_raw_no_bp_hot_path(&mut self, _payload: &[u8]) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct StrictBpSink;

impl RawCaptureSink for StrictBpSink {
    fn append_raw(&mut self, payload: &[u8]) -> Result<()> {
        self.append_raw_bp_hot_path(payload)
    }

    fn bp_hot_path_contract(&self) -> BpHotPathSinkContract {
        BpHotPathSinkContract::strict()
    }

    fn bp_hot_path_runtime_observation(&self) -> Option<BpHotPathRuntimeObservation> {
        Some(BpHotPathRuntimeObservation::default())
    }

    fn append_raw_bp_hot_path(&mut self, _payload: &[u8]) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct StrictBpSinkMissingObservation;

impl RawCaptureSink for StrictBpSinkMissingObservation {
    fn append_raw(&mut self, payload: &[u8]) -> Result<()> {
        self.append_raw_bp_hot_path(payload)
    }

    fn bp_hot_path_contract(&self) -> BpHotPathSinkContract {
        BpHotPathSinkContract::strict()
    }

    fn append_raw_bp_hot_path(&mut self, _payload: &[u8]) -> Result<()> {
        Ok(())
    }
}

fn make_test_no_bp_adapter(max_payload_bytes: usize) -> NoBpFastQueueAdapter {
    let max_payload_bytes_u32 =
        u32::try_from(max_payload_bytes).expect("max_payload_bytes must fit u32");
    let queue = FastQueue::create(
        fastqueue::FastQueueConfig::new(1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(max_payload_bytes_u32),
    )
    .expect("queue create");
    NoBpFastQueueAdapter::new(&queue, "dcq-ingest-test-adapter", max_payload_bytes)
        .expect("adapter")
}

fn make_test_bp_adapter(max_payload_bytes: usize) -> BpBoundedAdapter {
    let (_tx, rx) = bp_bounded_channel(1, max_payload_bytes, 1).expect("bp channel");
    BpBoundedAdapter::new(rx).expect("bp adapter")
}

#[test]
fn fastqueue_dependency_contract_overwrite_permitted_expected() {
    validate_fastqueue_dependency_backend(CopyBackendKind::OverwritePermitted)
        .expect("overwrite_permitted backend satisfies no_bp dependency contract");
}

#[test]
fn fastqueue_dependency_contract_no_overwrite_rejected_expected() {
    let err = validate_fastqueue_dependency_backend(CopyBackendKind::NoOverwrite)
        .expect_err("no_overwrite backend must fail closed for dcq no_bp");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn no_bp_metrics_snapshot_hot_path_does_not_advance_emit_state_expected() {
    let queue = FastQueue::create(
        fastqueue::FastQueueConfig::new(1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(256),
    )
    .expect("queue create");
    let mut adapter =
        NoBpFastQueueAdapter::new(&queue, "dcq-ingest-hot-snapshot", 256).expect("adapter");
    let mut producer = queue.producer().expect("producer");
    for _ in 0..8 {
        producer.write(&[0xAB; 240]).expect("write");
    }

    let mut sink = StrictNoBpSink;
    let err = adapter
        .poll_once(&mut sink)
        .expect_err("overwrite must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let state_before = *adapter.metrics_emit_state.borrow();
    let hot_snapshot = adapter.metrics_snapshot_hot_path();
    let state_after_hot_snapshot = *adapter.metrics_emit_state.borrow();
    assert!(
        hot_snapshot.fastqueue_overwrite_events_total > 0,
        "overwrite metric must be observed in hot snapshot"
    );
    assert_eq!(
        state_after_hot_snapshot.last_overwrite_events_total,
        state_before.last_overwrite_events_total,
        "hot-path snapshot must not advance emit state",
    );
    assert_eq!(
        state_after_hot_snapshot.last_overwritten_bytes_total,
        state_before.last_overwritten_bytes_total,
        "hot-path snapshot must not advance emit state",
    );

    let emitted_snapshot = adapter.emit_metrics_snapshot();
    let state_after_emit = *adapter.metrics_emit_state.borrow();
    assert_eq!(
        emitted_snapshot.fastqueue_overwrite_events_total,
        hot_snapshot.fastqueue_overwrite_events_total
    );
    assert_eq!(
        emitted_snapshot.fastqueue_overwritten_bytes_total,
        hot_snapshot.fastqueue_overwritten_bytes_total
    );
    assert_eq!(
        emitted_snapshot.fastqueue_invalid_size_total,
        hot_snapshot.fastqueue_invalid_size_total
    );
    assert_eq!(
        state_after_emit.last_overwrite_events_total,
        emitted_snapshot.fastqueue_overwrite_events_total,
        "cold-path emitter must advance emit state",
    );
    assert_eq!(
        state_after_emit.last_overwritten_bytes_total,
        emitted_snapshot.fastqueue_overwritten_bytes_total,
        "cold-path emitter must advance emit state",
    );
}

#[test]
fn no_bp_output_too_small_hard_stop_is_adapter_invariant_not_data_loss_expected() {
    let queue = FastQueue::create(
        fastqueue::FastQueueConfig::new(1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(256),
    )
    .expect("queue create");
    let mut adapter =
        NoBpFastQueueAdapter::new(&queue, "dcq-ingest-output-too-small", 256).expect("adapter");

    let err = adapter
        .handle_output_too_small_error()
        .expect_err("capacity breach must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
    let snapshot = adapter.metrics_snapshot_hot_path();
    assert_eq!(snapshot.fastqueue_overwrite_events_total, 0);
    assert_eq!(snapshot.fastqueue_overwritten_bytes_total, 0);
    assert_eq!(snapshot.fastqueue_invalid_size_total, 0);
    assert_eq!(snapshot.dcq_ingest_contract_violations_total, 0);
}

#[test]
fn no_bp_fallible_copy_stage_error_does_not_mark_data_loss_or_advance_expected() {
    let queue = FastQueue::create(
        fastqueue::FastQueueConfig::new(1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(256),
    )
    .expect("queue create");
    let mut producer = queue.producer().expect("producer");
    let mut adapter =
        NoBpFastQueueAdapter::new(&queue, "dcq-ingest-fallible-stage-error", 256).expect("adapter");

    producer.write(b"route:durable-body").expect("write");
    let start_cursor = adapter.consumer_cursor_snapshot();
    let mut prefix = [0u8; 6];
    let peek = adapter
        .peek_payload_prefix_copy_cursor_prevalidated(&mut prefix)
        .expect("peek")
        .expect("record");
    assert_eq!(&prefix, b"route:");

    let err = adapter
        .copy_peeked_payload_copier_prevalidated_fallible(peek.copy_token, |_, _| {
            Err(DcqError::FailClosed("raw stage rejected"))
        })
        .expect_err("stage error");
    assert!(matches!(
        err,
        NoBpPayloadCopyError::Copy(DcqError::FailClosed("raw stage rejected"))
    ));
    assert_eq!(adapter.consumer_cursor_snapshot(), start_cursor);

    let snapshot = adapter.metrics_snapshot_hot_path();
    assert_eq!(snapshot.fastqueue_overwrite_events_total, 0);
    assert_eq!(snapshot.fastqueue_overwritten_bytes_total, 0);
    assert_eq!(snapshot.fastqueue_invalid_size_total, 0);

    let mut prefix_again = [0u8; 6];
    let peek_again = adapter
        .peek_payload_prefix_copy_cursor_prevalidated(&mut prefix_again)
        .expect("peek again")
        .expect("record again");
    assert_eq!(&prefix_again, b"route:");
    let mut copied = [0u8; 18];
    let commit = adapter
        .copy_peeked_payload_copier_prevalidated_fallible(peek_again.copy_token, |_, copier| {
            copier.copy_range_to(0, &mut copied)
        })
        .expect("copy after stage error")
        .expect("commit");
    assert_eq!(&copied, b"route:durable-body");
    adapter.commit_payload_copy_prevalidated(commit);
    assert_ne!(adapter.consumer_cursor_snapshot(), start_cursor);
}

#[test]
fn no_bp_capture_missing_runtime_observation_hard_stop_expected() {
    let queue = FastQueue::create(
        fastqueue::FastQueueConfig::new(1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(256),
    )
    .expect("queue create");
    let mut adapter =
        NoBpFastQueueAdapter::new(&queue, "dcq-ingest-no-observation", 256).expect("adapter");
    let mut producer = queue.producer().expect("producer");
    producer.write(&[0x01; 32]).expect("write");

    let mut sink = StrictNoBpSinkMissingObservation;
    let err = adapter
        .poll_once(&mut sink)
        .expect_err("missing runtime observation must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert_eq!(
        adapter
            .metrics_snapshot_hot_path()
            .dcq_ingest_contract_violations_total,
        1
    );
}

#[test]
fn no_bp_observation_delta_runtime_limit_violation_hard_stop_expected() {
    let before = NoBpHotPathRuntimeObservation::default();
    let cases = [
        (
            "allocation",
            NoBpHotPathRuntimeObservation {
                alloc_events_total: 1,
                blocking_events_total: 0,
                syscall_events_total: 0,
            },
        ),
        (
            "blocking",
            NoBpHotPathRuntimeObservation {
                alloc_events_total: 0,
                blocking_events_total: 1,
                syscall_events_total: 0,
            },
        ),
        (
            "syscall",
            NoBpHotPathRuntimeObservation {
                alloc_events_total: 0,
                blocking_events_total: 0,
                syscall_events_total: 1,
            },
        ),
    ];

    for (label, after) in cases {
        let mut adapter = make_test_no_bp_adapter(256);
        let err = match adapter.validate_sink_hot_path_observation_delta(before, after) {
            Ok(()) => panic!("{label} delta must hard-stop"),
            Err(err) => err,
        };
        assert!(matches!(err, DcqError::HardStop(_)), "{label} delta");
        assert_eq!(
            adapter
                .metrics_snapshot_hot_path()
                .dcq_ingest_contract_violations_total,
            1,
            "{label} delta must increment no-bp contract violations"
        );
    }
}

#[test]
fn bp_capture_missing_runtime_observation_hard_stop_expected() {
    let (tx, rx) = bp_bounded_channel(1, 256, 1).expect("bp channel");
    let adapter = BpBoundedAdapter::new(rx).expect("bp adapter");
    tx.send(vec![0x1]).expect("send");

    let mut sink = StrictBpSinkMissingObservation;
    let err = adapter
        .recv_once(Duration::from_millis(100), &mut sink)
        .expect_err("missing runtime observation must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn bp_observation_delta_runtime_limit_violation_hard_stop_expected() {
    let before = BpHotPathRuntimeObservation::default();
    let cases = [
        (
            "allocation",
            BpHotPathRuntimeObservation {
                alloc_events_total: 1,
                blocking_events_total: 0,
                syscall_events_total: 0,
            },
        ),
        (
            "blocking",
            BpHotPathRuntimeObservation {
                alloc_events_total: 0,
                blocking_events_total: 1,
                syscall_events_total: 0,
            },
        ),
        (
            "syscall",
            BpHotPathRuntimeObservation {
                alloc_events_total: 0,
                blocking_events_total: 0,
                syscall_events_total: 1,
            },
        ),
    ];

    for (label, after) in cases {
        let adapter = make_test_bp_adapter(256);
        let err = match adapter.validate_sink_hot_path_observation_delta(before, after) {
            Ok(()) => panic!("{label} delta must hard-stop"),
            Err(err) => err,
        };
        assert!(matches!(err, DcqError::HardStop(_)), "{label} delta");
    }
}

#[test]
fn bp_recv_once_enforces_sink_contract_expected() {
    let (tx, rx) = bp_bounded_channel(1, 256, 1).expect("bp channel");
    let adapter = BpBoundedAdapter::new(rx).expect("bp adapter");
    tx.send(vec![0x2]).expect("send");

    let mut sink = StrictNoBpSink;
    let err = adapter
        .recv_once(Duration::from_millis(100), &mut sink)
        .expect_err("bp adapter must enforce strict bp sink contract");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn bp_recv_once_with_strict_sink_expected() {
    let (tx, rx) = bp_bounded_channel(1, 256, 1).expect("bp channel");
    let adapter = BpBoundedAdapter::new(rx).expect("bp adapter");
    tx.send(vec![0x3]).expect("send");

    let mut sink = StrictBpSink;
    let ok = adapter
        .recv_once(Duration::from_millis(100), &mut sink)
        .expect("strict bp sink should pass");
    assert!(ok);
}
