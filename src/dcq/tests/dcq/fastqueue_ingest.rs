use dcq::{
    validate_ingest_binding, DcqError, IngestLaneMode, IngestQueueKind, NoBpFastQueueAdapter,
    NoBpHotPathRuntimeObservation, NoBpHotPathSinkContract, RawCaptureSink,
};
use fastqueue::{FastQueue, FastQueueConfig};
use std::sync::Mutex;

static NO_BP_RUNTIME_METRICS_LOCK: Mutex<()> = Mutex::new(());

fn with_no_bp_runtime_metrics<T>(run: impl FnOnce() -> T) -> T {
    let _guard = NO_BP_RUNTIME_METRICS_LOCK
        .lock()
        .expect("no-bp runtime metrics lock");
    run()
}

#[derive(Default)]
struct CollectSink {
    items: Vec<Vec<u8>>,
}

impl RawCaptureSink for CollectSink {
    fn append_raw(&mut self, payload: &[u8]) -> dcq::Result<()> {
        self.items.push(payload.to_vec());
        Ok(())
    }
}

struct NoBpHotPathSink {
    payload: Vec<u8>,
    record_count: u64,
    alloc_events_total: u64,
    blocking_events_total: u64,
    syscall_events_total: u64,
}

impl NoBpHotPathSink {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            payload: Vec::with_capacity(capacity),
            record_count: 0,
            alloc_events_total: 0,
            blocking_events_total: 0,
            syscall_events_total: 0,
        }
    }

    fn payload(&self) -> &[u8] {
        &self.payload
    }
}

impl RawCaptureSink for NoBpHotPathSink {
    fn append_raw(&mut self, payload: &[u8]) -> dcq::Result<()> {
        self.append_raw_no_bp_hot_path(payload)
    }

    fn no_bp_hot_path_contract(&self) -> NoBpHotPathSinkContract {
        NoBpHotPathSinkContract::strict()
    }

    fn no_bp_hot_path_runtime_observation(&self) -> Option<NoBpHotPathRuntimeObservation> {
        Some(NoBpHotPathRuntimeObservation {
            alloc_events_total: self.alloc_events_total,
            blocking_events_total: self.blocking_events_total,
            syscall_events_total: self.syscall_events_total,
        })
    }

    fn append_raw_no_bp_hot_path(&mut self, payload: &[u8]) -> dcq::Result<()> {
        if payload.len() > self.payload.capacity() {
            return Err(DcqError::HardStop(
                "test no-bp sink capacity exceeded on hot-path append",
            ));
        }
        self.payload.clear();
        self.payload.extend_from_slice(payload);
        self.record_count = self.record_count.saturating_add(1);
        Ok(())
    }
}

#[test]
fn no_bp_lane_fastqueue_only_and_no_direct_append_expected() {
    validate_ingest_binding(
        IngestLaneMode::NoBp,
        IngestQueueKind::FastQueue,
        &[String::from("partition-0")],
    )
    .expect("binding");

    let queue = FastQueue::create(
        FastQueueConfig::new(8 * 1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(256),
    )
    .expect("queue create");
    let mut adapter = NoBpFastQueueAdapter::new(&queue, "integration-no-bp", 256).expect("adapter");

    let mut producer = queue.producer().expect("producer");
    producer.write(b"raw-bytes").expect("write");

    let mut sink = NoBpHotPathSink::with_capacity(256);
    let mut has_one = false;
    for _ in 0..128 {
        if adapter.poll_once(&mut sink).expect("poll") {
            has_one = true;
            break;
        }
        std::thread::yield_now();
    }
    assert!(has_one);
    assert_eq!(sink.payload(), b"raw-bytes");
    let metrics = with_no_bp_runtime_metrics(|| adapter.metrics_snapshot());
    assert!(metrics.fastqueue_ingest_bytes_total >= b"raw-bytes".len() as u64);
    assert_eq!(metrics.fastqueue_overwrite_events_total, 0);
    assert!(metrics.fastqueue_ingest_bytes_per_sec > 0);

    let empty = adapter.poll_once(&mut sink).expect("poll empty");
    assert!(!empty);
}

#[test]
fn no_bp_lane_overwrite_detection_hard_stop_expected() {
    let queue = FastQueue::create(
        FastQueueConfig::new(1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(256),
    )
    .expect("queue create");
    let mut adapter =
        NoBpFastQueueAdapter::new(&queue, "integration-overwrite", 256).expect("adapter");
    let mut producer = queue.producer().expect("producer");

    // Force overwrite path in overwrite_permitted mode.
    for _ in 0..8 {
        producer.write(&[0xAB; 240]).expect("write");
    }

    let mut sink = NoBpHotPathSink::with_capacity(256);
    let err = adapter
        .poll_once(&mut sink)
        .expect_err("overwrite must hard-stop no_bp lane");
    assert!(matches!(err, DcqError::HardStop(_)));
    let metrics = with_no_bp_runtime_metrics(|| adapter.metrics_snapshot());
    assert!(metrics.fastqueue_overwrite_events_total >= 1);
}

#[test]
fn no_bp_lane_zero_length_record_not_treated_as_empty_expected() {
    let queue = FastQueue::create(
        FastQueueConfig::new(8 * 1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(256),
    )
    .expect("queue create");
    let mut adapter = NoBpFastQueueAdapter::new(&queue, "integration-zero", 256).expect("adapter");
    let mut producer = queue.producer().expect("producer");
    producer.write(&[]).expect("zero write");

    let mut sink = NoBpHotPathSink::with_capacity(256);
    let mut appended = false;
    for _ in 0..128 {
        if adapter.poll_once(&mut sink).expect("poll") {
            appended = true;
            break;
        }
        std::thread::yield_now();
    }

    assert!(appended);
    assert!(sink.payload().is_empty());
}

#[test]
fn no_bp_lane_lag_metrics_separate_committed_and_overwrite_risk_expected() {
    let queue = FastQueue::create(
        FastQueueConfig::new(8 * 1024)
            .with_block_alignment(8)
            .with_write_block_bytes(1024)
            .with_max_payload_bytes(256),
    )
    .expect("queue create");
    let mut adapter = NoBpFastQueueAdapter::new(&queue, "integration-lag", 256).expect("adapter");
    let mut producer = queue.producer().expect("producer");
    producer.write(b"x").expect("write");

    let (read_before, write_before) = queue.counters();
    let mut sink = NoBpHotPathSink::with_capacity(256);
    let hot_before = adapter.metrics_snapshot_hot_path();
    assert_eq!(
        hot_before.fastqueue_consumer_lag_bytes, 0,
        "hot-path snapshot must not sample FastQueue lag"
    );

    let metrics = with_no_bp_runtime_metrics(|| adapter.metrics_snapshot());
    assert_eq!(metrics.fastqueue_consumer_lag_bytes, read_before);
    assert_eq!(metrics.fastqueue_consumer_overwrite_lag_bytes, write_before);

    let _ = adapter.poll_once(&mut sink).expect("poll");
    let drained = with_no_bp_runtime_metrics(|| adapter.metrics_snapshot());
    let (_, write_after) = queue.counters();
    assert_eq!(drained.fastqueue_consumer_lag_bytes, 0);
    assert_eq!(
        drained.fastqueue_consumer_overwrite_lag_bytes,
        write_after.saturating_sub(adapter.consumer_cursor_snapshot())
    );
}

#[test]
fn no_bp_lane_sink_contract_unverified_hard_stop_expected() {
    let queue = FastQueue::create(
        FastQueueConfig::new(8 * 1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(256),
    )
    .expect("queue create");
    let mut adapter =
        NoBpFastQueueAdapter::new(&queue, "integration-contract", 256).expect("adapter");
    let mut producer = queue.producer().expect("producer");
    producer.write(b"raw-bytes").expect("write");

    let mut sink = CollectSink::default();
    let err = adapter
        .poll_once(&mut sink)
        .expect_err("unverified sink contract must hard-stop no_bp lane");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert_eq!(
        adapter
            .metrics_snapshot_hot_path()
            .dcq_ingest_contract_violations_total,
        1
    );
}
