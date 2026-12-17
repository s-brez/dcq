use std::thread;
use std::time::Duration;

use dcq::{
    bp_bounded_channel, validate_ingest_binding, BpBoundedAdapter, BpHotPathRuntimeObservation,
    BpHotPathSinkContract, DcqError, IngestLaneMode, IngestQueueKind, RawCaptureSink,
};

#[derive(Default)]
struct CollectSink {
    items: Vec<Vec<u8>>,
}

impl RawCaptureSink for CollectSink {
    fn append_raw(&mut self, payload: &[u8]) -> dcq::Result<()> {
        self.append_raw_bp_hot_path(payload)
    }

    fn bp_hot_path_contract(&self) -> BpHotPathSinkContract {
        BpHotPathSinkContract::strict()
    }

    fn bp_hot_path_runtime_observation(&self) -> Option<BpHotPathRuntimeObservation> {
        Some(BpHotPathRuntimeObservation::default())
    }

    fn append_raw_bp_hot_path(&mut self, payload: &[u8]) -> dcq::Result<()> {
        self.items.push(payload.to_vec());
        Ok(())
    }
}

#[test]
fn bp_lane_bounded_pressure_contract_expected() {
    validate_ingest_binding(
        IngestLaneMode::Bp,
        IngestQueueKind::CooperativeBounded,
        &[String::from("partition-0")],
    )
    .expect("binding");

    let (tx, rx) = bp_bounded_channel(1, 128, 1).expect("bp channel");
    tx.send(b"one".to_vec()).expect("first send");
    let full = tx
        .try_send(b"two".to_vec())
        .expect_err("second send should hit bounded pressure");
    assert!(full.is_full());

    let adapter = BpBoundedAdapter::new(rx).expect("adapter");
    adapter.set_queue_occupancy_bytes(3).expect("set occupancy");
    adapter.set_backpressure_active(true).expect("set active");
    let mut sink = CollectSink::default();
    let got = adapter
        .recv_once(Duration::from_millis(100), &mut sink)
        .expect("recv");
    assert!(got);
    assert_eq!(sink.items, vec![b"one".to_vec()]);
    let metrics = adapter.metrics_snapshot().expect("metrics");
    assert_eq!(metrics.dcq_ingest_queue_occupancy_bytes, 3);
    assert!(!metrics.dcq_ingest_backpressure_active);
    assert_eq!(metrics.dcq_ingest_contract_violations_total, 0);
    assert!(metrics.dcq_ingest_bytes_total >= b"one".len() as u64);
}

#[test]
fn bp_lane_consumer_disconnect_hard_stop_expected() {
    let (tx, rx) = bp_bounded_channel(1, 16, 1).expect("bp channel");
    let adapter = BpBoundedAdapter::new(rx).expect("adapter");
    let mut sink = CollectSink::default();
    drop(tx);
    let err = adapter
        .recv_once(Duration::from_millis(10), &mut sink)
        .expect_err("disconnect should hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
    let metrics = adapter.metrics_snapshot().expect("metrics");
    assert_eq!(metrics.dcq_ingest_contract_violations_total, 1);
}

#[test]
fn bp_lane_try_send_oversize_contract_violation_expected() {
    let (tx, _rx) = bp_bounded_channel(1, 4, 1).expect("bp channel");
    let err = tx
        .try_send(b"12345".to_vec())
        .expect_err("oversize payload must not be reported as queue full");
    assert!(err.is_oversize());
    assert!(!err.is_full());
}

#[test]
fn bp_lane_controls_not_active_in_no_bp_expected() {
    // No BP binding must reject cooperative queue kind.
    let err = validate_ingest_binding(
        IngestLaneMode::NoBp,
        IngestQueueKind::CooperativeBounded,
        &[String::from("partition-0")],
    )
    .expect_err("no_bp lane must reject cooperative queue");
    assert!(matches!(err, DcqError::FailClosed(_)));

    // Producer remains non-blocking in no_bp path.
    let join = thread::spawn(|| {
        let queue = fastqueue::FastQueue::create(
            fastqueue::FastQueueConfig::new(8 * 1024)
                .with_block_alignment(8)
                .with_write_block_bytes(0)
                .with_max_payload_bytes(128),
        )
        .expect("queue");
        let mut producer = queue.producer().expect("producer");
        producer.write(b"no-bp").expect("write");
    });
    join.join().expect("join");
}

#[derive(Default)]
struct UnverifiedSink;

impl RawCaptureSink for UnverifiedSink {
    fn append_raw(&mut self, _payload: &[u8]) -> dcq::Result<()> {
        Ok(())
    }
}

#[test]
fn bp_lane_unverified_sink_contract_hard_stop_expected() {
    let (tx, rx) = bp_bounded_channel(1, 128, 1).expect("bp channel");
    let adapter = BpBoundedAdapter::new(rx).expect("adapter");
    tx.send(b"one".to_vec()).expect("send");

    let mut sink = UnverifiedSink;
    let err = adapter
        .recv_once(Duration::from_millis(100), &mut sink)
        .expect_err("unverified bp sink contract must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}
