use dcq::{
    NoBpFastQueueAdapter, NoBpHotPathRuntimeObservation, NoBpHotPathSinkContract, RawCaptureSink,
};
use fastqueue::{FastQueue, FastQueueConfig};

struct CollectSink {
    payload: Vec<u8>,
    alloc_events_total: u64,
    blocking_events_total: u64,
    syscall_events_total: u64,
}

impl Default for CollectSink {
    fn default() -> Self {
        Self {
            payload: Vec::with_capacity(256),
            alloc_events_total: 0,
            blocking_events_total: 0,
            syscall_events_total: 0,
        }
    }
}

impl RawCaptureSink for CollectSink {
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
            return Err(dcq::DcqError::HardStop(
                "test no-bp sink capacity exceeded on hot-path append",
            ));
        }
        self.payload.clear();
        self.payload.extend_from_slice(payload);
        Ok(())
    }
}

#[test]
fn dcq_forces_overwrite_permitted() {
    let queue = FastQueue::create(
        FastQueueConfig::new(8 * 1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(256),
    )
    .expect("queue create");

    let mut adapter = NoBpFastQueueAdapter::new(&queue, "integration-mode", 256).expect("adapter");
    // This call remains safe-only when FastQueue is compiled with the
    // overwrite-permitted backend. If DCQ were built against no_overwrite,
    // this would require an unsafe call and fail this integration contract.
    let mut producer = queue.producer().expect("producer");
    producer.write(b"raw-bytes").expect("write");

    let mut sink = CollectSink::default();
    let mut appended = false;
    for _ in 0..128 {
        if adapter.poll_once(&mut sink).expect("poll") {
            appended = true;
            break;
        }
        std::thread::yield_now();
    }

    assert!(appended);
    assert_eq!(sink.payload, b"raw-bytes".to_vec());
}
