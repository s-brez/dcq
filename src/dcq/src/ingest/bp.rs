use super::*;

#[derive(Debug, Default)]
struct BpIngestMetricsAtomics {
    dcq_ingest_queue_occupancy_bytes: AtomicU64,
    dcq_ingest_backpressure_active: AtomicBool,
    dcq_ingest_backpressure_block_us_total: AtomicU64,
    dcq_ingest_contract_violations_total: AtomicU64,
    dcq_ingest_bytes_total: AtomicU64,
}

/// Bounded cooperative queue contract required by `ingest_lane_mode=bp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpQueueContract {
    capacity_slots: usize,
    max_payload_bytes: usize,
    backpressure_max_block_s: u64,
    deterministic_full_signal: bool,
    producer_backpressure_supported: bool,
    drop_overwrite_forbidden: bool,
}

impl BpQueueContract {
    fn validate(self) -> Result<Self> {
        if self.capacity_slots == 0
            || self.max_payload_bytes == 0
            || !self.deterministic_full_signal
            || !self.producer_backpressure_supported
            || !self.drop_overwrite_forbidden
            || self.backpressure_max_block_s == 0
        {
            return Err(DcqError::FailClosed(
                "bp cooperative queue contract is not enforceable",
            ));
        }
        Ok(self)
    }

    /// Capacity in queue slots.
    pub fn capacity_slots(self) -> usize {
        self.capacity_slots
    }

    /// Maximum payload bytes allowed per enqueue.
    pub fn max_payload_bytes(self) -> usize {
        self.max_payload_bytes
    }

    /// Max allowed continuous producer block interval (seconds).
    pub fn backpressure_max_block_s(self) -> u64 {
        self.backpressure_max_block_s
    }
}

/// Producer handle for bounded cooperative BP queue.
#[derive(Debug, Clone)]
pub struct BpBoundedQueueSender {
    sender: Sender<BpPayload>,
    contract: BpQueueContract,
}

/// Non-blocking BP enqueue error classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BpTrySendError {
    /// Queue is full and producer should apply backpressure/retry policy.
    Full(Vec<u8>),
    /// Queue channel is disconnected.
    Disconnected(Vec<u8>),
    /// Payload violates max-size contract and must be treated as a violation.
    Oversize {
        /// Rejected payload.
        payload: Vec<u8>,
        /// Configured maximum payload bytes.
        max_payload_bytes: usize,
    },
}

impl BpTrySendError {
    /// Whether this error is queue-full backpressure.
    pub fn is_full(&self) -> bool {
        matches!(self, Self::Full(_))
    }

    /// Whether this error indicates channel disconnect.
    pub fn is_disconnected(&self) -> bool {
        matches!(self, Self::Disconnected(_))
    }

    /// Whether this error indicates oversize contract violation.
    pub fn is_oversize(&self) -> bool {
        matches!(self, Self::Oversize { .. })
    }
}

impl BpBoundedQueueSender {
    /// Send one payload, blocking when the bounded queue is full up to the
    /// configured backpressure budget.
    pub fn send(&self, payload: Vec<u8>) -> Result<()> {
        if payload.len() > self.contract.max_payload_bytes {
            return Err(DcqError::HardStop(
                "bp ingress payload exceeded configured max before enqueue",
            ));
        }
        let payload = BpPayload(payload);
        let max_block = Duration::from_secs(self.contract.backpressure_max_block_s);
        match self.sender.send_timeout(payload, max_block) {
            Ok(()) => Ok(()),
            Err(SendTimeoutError::Timeout(_)) => Err(DcqError::HardStop(
                "bp producer backpressure_max_block_s breached",
            )),
            Err(SendTimeoutError::Disconnected(_)) => {
                Err(DcqError::HardStop("bp ingress queue disconnected"))
            }
        }
    }

    /// Non-blocking send used for deterministic `Full` signaling.
    pub fn try_send(&self, payload: Vec<u8>) -> std::result::Result<(), BpTrySendError> {
        if payload.len() > self.contract.max_payload_bytes {
            return Err(BpTrySendError::Oversize {
                payload,
                max_payload_bytes: self.contract.max_payload_bytes,
            });
        }
        match self.sender.try_send(BpPayload(payload)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(payload)) => Err(BpTrySendError::Full(payload.0)),
            Err(TrySendError::Disconnected(payload)) => {
                Err(BpTrySendError::Disconnected(payload.0))
            }
        }
    }

    /// Queue contract metadata.
    pub fn contract(&self) -> BpQueueContract {
        self.contract
    }
}

/// Consumer handle for bounded cooperative BP queue.
#[derive(Debug)]
pub struct BpBoundedQueueReceiver {
    receiver: Receiver<BpPayload>,
    contract: BpQueueContract,
}

impl BpBoundedQueueReceiver {
    fn recv_timeout(&self, timeout: Duration) -> std::result::Result<BpPayload, RecvTimeoutError> {
        self.receiver.recv_timeout(timeout)
    }

    /// Queue contract metadata.
    pub fn contract(&self) -> BpQueueContract {
        self.contract
    }
}

/// Create one bounded cooperative queue pair for BP ingest mode.
pub fn bp_bounded_channel(
    capacity_slots: usize,
    max_payload_bytes: usize,
    backpressure_max_block_s: u64,
) -> Result<(BpBoundedQueueSender, BpBoundedQueueReceiver)> {
    let contract = BpQueueContract {
        capacity_slots,
        max_payload_bytes,
        backpressure_max_block_s,
        deterministic_full_signal: true,
        producer_backpressure_supported: true,
        drop_overwrite_forbidden: true,
    }
    .validate()?;

    let (sender, receiver) = bounded::<BpPayload>(capacity_slots);
    Ok((
        BpBoundedQueueSender { sender, contract },
        BpBoundedQueueReceiver { receiver, contract },
    ))
}

#[derive(Debug)]
struct BpPayload(Vec<u8>);

/// `ingest_lane_mode=bp` adapter backed by a bounded cooperative queue.
#[derive(Debug)]
pub struct BpBoundedAdapter {
    receiver: BpBoundedQueueReceiver,
    metrics: BpIngestMetricsAtomics,
}

impl BpBoundedAdapter {
    /// Create adapter from a bounded cooperative queue receiver.
    pub fn new(receiver: BpBoundedQueueReceiver) -> Result<Self> {
        receiver.contract().validate()?;
        Ok(Self {
            receiver,
            metrics: BpIngestMetricsAtomics::default(),
        })
    }

    /// Return a snapshot of bp ingest contract metrics.
    pub fn metrics_snapshot(&self) -> Result<BpIngestMetrics> {
        Ok(BpIngestMetrics {
            dcq_ingest_queue_occupancy_bytes: self
                .metrics
                .dcq_ingest_queue_occupancy_bytes
                .load(Ordering::Relaxed),
            dcq_ingest_backpressure_active: self
                .metrics
                .dcq_ingest_backpressure_active
                .load(Ordering::Relaxed),
            dcq_ingest_backpressure_block_us_total: self
                .metrics
                .dcq_ingest_backpressure_block_us_total
                .load(Ordering::Relaxed),
            dcq_ingest_contract_violations_total: self
                .metrics
                .dcq_ingest_contract_violations_total
                .load(Ordering::Relaxed),
            dcq_ingest_bytes_total: self.metrics.dcq_ingest_bytes_total.load(Ordering::Relaxed),
        })
    }

    /// Set queue occupancy gauge from the cooperative queue implementation.
    pub fn set_queue_occupancy_bytes(&self, occupancy_bytes: u64) -> Result<()> {
        self.metrics
            .dcq_ingest_queue_occupancy_bytes
            .store(occupancy_bytes, Ordering::Relaxed);
        Ok(())
    }

    /// Set whether backpressure is currently asserted.
    pub fn set_backpressure_active(&self, active: bool) -> Result<()> {
        self.metrics
            .dcq_ingest_backpressure_active
            .store(active, Ordering::Relaxed);
        Ok(())
    }

    /// Record one queue contract violation.
    pub fn record_contract_violation(&self) -> Result<()> {
        self.metrics
            .dcq_ingest_contract_violations_total
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Receive and append at most one payload.
    ///
    /// Returns `Ok(true)` when one payload was appended, `Ok(false)` when the
    /// queue was empty for the provided timeout.
    pub fn recv_once(&self, timeout: Duration, sink: &mut impl RawCaptureSink) -> Result<bool> {
        let start = Instant::now();
        if !sink.bp_hot_path_contract().is_strict() {
            return self.handle_sink_contract_violation();
        }
        if !sink.raw_capture_staging_available() {
            return self.handle_sink_staging_unavailable();
        }
        match self.receiver.recv_timeout(timeout) {
            Ok(payload) => {
                let blocked_us = start.elapsed().as_micros() as u64;
                self.metrics
                    .dcq_ingest_backpressure_block_us_total
                    .fetch_add(blocked_us, Ordering::Relaxed);
                self.metrics
                    .dcq_ingest_backpressure_active
                    .store(false, Ordering::Relaxed);
                if payload.0.len() > self.receiver.contract().max_payload_bytes {
                    self.record_bp_contract_violation();
                    return Err(DcqError::HardStop(
                        "bp ingress payload exceeded configured max",
                    ));
                }
                self.metrics
                    .dcq_ingest_bytes_total
                    .fetch_add(payload.0.len() as u64, Ordering::Relaxed);
                let observation_before = self.capture_sink_hot_path_observation(sink)?;
                sink.append_raw_bp_hot_path(&payload.0)?;
                let observation_after = self.capture_sink_hot_path_observation(sink)?;
                self.validate_sink_hot_path_observation_delta(
                    observation_before,
                    observation_after,
                )?;
                Ok(true)
            }
            Err(RecvTimeoutError::Timeout) => {
                let blocked_us = start.elapsed().as_micros() as u64;
                self.metrics
                    .dcq_ingest_backpressure_block_us_total
                    .fetch_add(blocked_us, Ordering::Relaxed);
                self.metrics
                    .dcq_ingest_backpressure_active
                    .store(false, Ordering::Relaxed);
                Ok(false)
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.record_bp_contract_violation();
                Err(DcqError::HardStop("bp ingress queue disconnected"))
            }
        }
    }

    fn capture_sink_hot_path_observation(
        &self,
        sink: &impl RawCaptureSink,
    ) -> Result<BpHotPathRuntimeObservation> {
        match sink.bp_hot_path_runtime_observation() {
            Some(observation) => Ok(observation),
            None => self.handle_missing_sink_hot_path_observation(),
        }
    }

    pub(crate) fn validate_sink_hot_path_observation_delta(
        &self,
        before: BpHotPathRuntimeObservation,
        after: BpHotPathRuntimeObservation,
    ) -> Result<()> {
        if after.alloc_events_total > before.alloc_events_total {
            return self.handle_sink_hot_path_allocation_observed();
        }
        if after.blocking_events_total > before.blocking_events_total {
            return self.handle_sink_hot_path_blocking_observed();
        }
        if after.syscall_events_total > before.syscall_events_total {
            return self.handle_sink_hot_path_syscall_observed();
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn record_bp_contract_violation(&self) {
        self.metrics
            .dcq_ingest_contract_violations_total
            .fetch_add(1, Ordering::Relaxed);
    }

    #[cold]
    #[inline(never)]
    fn handle_sink_contract_violation(&self) -> Result<bool> {
        self.record_bp_contract_violation();
        Err(DcqError::HardStop(
            "bp sink contract requires no-allocation, non-blocking, syscall-free, and runtime-observable append behavior",
        ))
    }

    #[cold]
    #[inline(never)]
    fn handle_sink_staging_unavailable(&self) -> Result<bool> {
        self.record_bp_contract_violation();
        Err(DcqError::HardStop(RAW_CAPTURE_STAGED_PAYLOAD_HARD_STOP))
    }

    #[cold]
    #[inline(never)]
    fn handle_missing_sink_hot_path_observation(&self) -> Result<BpHotPathRuntimeObservation> {
        self.record_bp_contract_violation();
        Err(DcqError::HardStop(
            "bp sink strict contract requires runtime observation counters",
        ))
    }

    #[cold]
    #[inline(never)]
    fn handle_sink_hot_path_allocation_observed(&self) -> Result<()> {
        self.record_bp_contract_violation();
        Err(DcqError::HardStop(
            "bp sink observed allocation on append handoff",
        ))
    }

    #[cold]
    #[inline(never)]
    fn handle_sink_hot_path_blocking_observed(&self) -> Result<()> {
        self.record_bp_contract_violation();
        Err(DcqError::HardStop(
            "bp sink observed blocking on append handoff",
        ))
    }

    #[cold]
    #[inline(never)]
    fn handle_sink_hot_path_syscall_observed(&self) -> Result<()> {
        self.record_bp_contract_violation();
        Err(DcqError::HardStop(
            "bp sink observed syscall on append handoff",
        ))
    }
}
