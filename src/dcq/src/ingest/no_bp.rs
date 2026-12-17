use super::*;

/// `ingest_lane_mode=no_bp` adapter backed by FastQueue.
pub struct NoBpFastQueueAdapter {
    consumer: fastqueue::Consumer,
    scratch: Option<Vec<u8>>,
    queue_max_payload_bytes: usize,
    queue_bytes: u64,
    require_direct_read_buffer: bool,
    metrics: NoBpIngestMetrics,
    pub(crate) metrics_emit_state: RefCell<NoBpMetricsEmitState>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct NoBpMetricsEmitState {
    pub(crate) started_at: Instant,
    pub(crate) last_overwrite_events_total: u64,
    pub(crate) last_overwritten_bytes_total: u64,
}

/// Validated non-advancing FastQueue payload-prefix peek.
#[derive(Debug, Clone, Copy)]
pub struct NoBpPayloadPrefixPeek {
    /// Full record payload length in bytes.
    pub payload_len: usize,
    /// Exclusive byte cursor for the complete FastQueue record.
    pub end_cursor: u64,
}

/// Validated non-advancing FastQueue payload-prefix peek with a deferred copy
/// token for the same record.
#[derive(Debug)]
pub struct NoBpPayloadPrefixCopyPeek {
    /// Full record payload length in bytes.
    pub payload_len: usize,
    /// Exclusive byte cursor for the complete FastQueue record.
    pub end_cursor: u64,
    /// Opaque token that lets the caller copy this peeked payload after routing.
    pub copy_token: fastqueue::PayloadPrefixCopyToken,
}

/// Failure returned by fallible no-bp FastQueue payload-copy handoff.
#[derive(Debug)]
pub enum NoBpPayloadCopyError<E> {
    /// DCQ-adapter side failure, including proven FastQueue data loss.
    Dcq(DcqError),
    /// Caller-owned stage/copy target failure.
    Copy(E),
}

impl NoBpFastQueueAdapter {
    /// Create adapter with explicit consumer label and scratch capacity.
    ///
    /// The provided capacity must cover the attached FastQueue payload bound.
    /// The scratch buffer is sized from the queue itself so a lossless no_bp
    /// consumer cannot run with a smaller live read buffer than the producer is
    /// allowed to fill.
    pub fn new(queue: &FastQueue, consumer_label: &str, max_payload_bytes: usize) -> Result<Self> {
        if max_payload_bytes == 0 {
            return Err(DcqError::InvalidFormat(
                "max_payload_bytes",
                "must be greater than zero",
            ));
        }
        let queue_max_payload_bytes = queue.max_payload_bytes();
        if max_payload_bytes < queue_max_payload_bytes {
            return Err(DcqError::FailClosed(
                "no_bp FastQueue adapter scratch capacity must cover FastQueue max payload bytes",
            ));
        }
        Ok(Self {
            consumer: queue.consumer(consumer_label),
            scratch: None,
            queue_max_payload_bytes,
            queue_bytes: queue.queue_bytes() as u64,
            require_direct_read_buffer: false,
            metrics: NoBpIngestMetrics::default(),
            metrics_emit_state: RefCell::new(NoBpMetricsEmitState {
                started_at: Instant::now(),
                last_overwrite_events_total: 0,
                last_overwritten_bytes_total: 0,
            }),
        })
    }

    /// Create an adapter for certified/lossless no-bp DCQ consumption.
    ///
    /// This path rejects sinks that cannot expose a preallocated direct-read
    /// buffer, keeping the FQ->DCQ hot handoff free of fallback allocation and an
    /// extra payload copy.
    pub fn new_direct_read_required(
        queue: &FastQueue,
        consumer_label: &str,
        max_payload_bytes: usize,
    ) -> Result<Self> {
        Self::new(queue, consumer_label, max_payload_bytes)
            .map(Self::with_required_direct_read_buffer)
    }

    /// Require the sink passed to `poll_once` to expose direct-read storage.
    pub fn with_required_direct_read_buffer(mut self) -> Self {
        self.require_direct_read_buffer = true;
        self
    }

    /// Return a no-bp ingest metrics snapshot for hot-path runtime gating.
    ///
    /// This accessor intentionally performs no registry export work so ingest
    /// execution paths can remain free of mutex/hashmap telemetry overhead.
    /// It also does not sample FastQueue lag counters; use the cold
    /// `emit_metrics_snapshot`/`metrics_snapshot` helpers when current lag
    /// gauges are needed.
    #[inline]
    pub fn metrics_snapshot_hot_path(&self) -> NoBpIngestMetrics {
        self.metrics
    }

    /// Returns the underlying FastQueue consumer cursor snapshot.
    #[inline]
    pub fn consumer_cursor_snapshot(&self) -> u64 {
        self.consumer.cursor_snapshot()
    }

    /// Return no-bp ingest metrics with cold-sampled FastQueue lag and rate.
    ///
    /// This is a cold-path helper for control/background telemetry snapshots
    /// and must not be used from producer/consumer hot loops.
    #[cold]
    #[inline(never)]
    pub fn emit_metrics_snapshot(&self) -> NoBpIngestMetrics {
        let (committed_lag_bytes, overwrite_lag_bytes) = self.consumer.lag_bytes_snapshot();
        let mut snapshot = self.metrics_snapshot_hot_path();
        snapshot.fastqueue_consumer_lag_bytes = committed_lag_bytes;
        snapshot.fastqueue_consumer_overwrite_lag_bytes = overwrite_lag_bytes;
        let mut emit_state = self.metrics_emit_state.borrow_mut();
        let elapsed_ns = Instant::now()
            .duration_since(emit_state.started_at)
            .as_nanos() as u64;
        let ingest_bytes_per_sec = if elapsed_ns == 0 {
            0
        } else {
            ((snapshot.fastqueue_ingest_bytes_total as u128)
                .saturating_mul(1_000_000_000u128)
                .saturating_div(elapsed_ns as u128))
            .min(u64::MAX as u128) as u64
        };
        snapshot.fastqueue_ingest_bytes_per_sec = ingest_bytes_per_sec;
        emit_state.last_overwrite_events_total = snapshot.fastqueue_overwrite_events_total;
        emit_state.last_overwritten_bytes_total = snapshot.fastqueue_overwritten_bytes_total;
        snapshot
    }

    /// Return a cold snapshot of no-bp ingest contract metrics.
    pub fn metrics_snapshot(&self) -> NoBpIngestMetrics {
        self.emit_metrics_snapshot()
    }

    /// Poll one FastQueue record and append it to sink.
    ///
    /// Returns `Ok(true)` when one payload was appended, `Ok(false)` when no
    /// payload is currently available.
    pub fn poll_once(&mut self, sink: &mut impl RawCaptureSink) -> Result<bool> {
        if !sink.no_bp_hot_path_contract().is_strict() {
            return self.handle_no_bp_contract_violation(NO_BP_SINK_CONTRACT_HARD_STOP);
        }
        if !sink.raw_capture_staging_available() {
            return self.handle_no_bp_contract_violation(RAW_CAPTURE_STAGED_PAYLOAD_HARD_STOP);
        }
        if let Some(read_status) = {
            sink.no_bp_direct_read_buffer_mut()
                .map(|buffer| self.consumer.try_read_status(buffer))
        } {
            return self.handle_no_bp_direct_read_status(sink, read_status);
        }
        if self.require_direct_read_buffer {
            return self.handle_no_bp_contract_violation(NO_BP_DIRECT_READ_REQUIRED_HARD_STOP);
        }
        let mut scratch = self
            .scratch
            .take()
            .unwrap_or_else(|| vec![0u8; self.queue_max_payload_bytes]);
        let read_status = self.consumer.try_read_status(&mut scratch);
        let result = match read_status {
            Ok(ReadStatus::NoData) => Ok(false),
            Ok(ReadStatus::Record { len }) => {
                let observation_before = self.capture_sink_hot_path_observation(sink)?;
                self.metrics.fastqueue_ingest_bytes_total = self
                    .metrics
                    .fastqueue_ingest_bytes_total
                    .saturating_add(len as u64);
                sink.append_raw_no_bp_hot_path(&scratch[..len])?;
                let observation_after = self.capture_sink_hot_path_observation(sink)?;
                self.validate_sink_hot_path_observation_delta(
                    observation_before,
                    observation_after,
                )?;
                Ok(true)
            }
            // Keep overflow/validation failure handling cold so the common poll
            // path stays compact and branch-predictable.
            Err(ReadError::Overflow | ReadError::OverflowAfter) => self.handle_overwrite_error(0),
            Err(ReadError::InvalidSize) => self.handle_invalid_size_error(0),
            Err(ReadError::OutputTooSmall { .. }) => self.handle_output_too_small_error(),
        };
        self.scratch = Some(scratch);
        result
    }

    /// Validate the direct-read sink contract before entering a certified
    /// no-bp FastQueue consumer loop.
    #[cold]
    #[inline(never)]
    pub fn validate_direct_read_sink(&mut self, sink: &mut impl RawCaptureSink) -> Result<()> {
        if !sink.no_bp_hot_path_contract().is_strict() {
            return self
                .handle_no_bp_contract_violation(NO_BP_SINK_CONTRACT_HARD_STOP)
                .map(|_| ());
        }
        if !sink.raw_capture_staging_available() {
            return self
                .handle_no_bp_contract_violation(RAW_CAPTURE_STAGED_PAYLOAD_HARD_STOP)
                .map(|_| ());
        }
        self.capture_sink_hot_path_observation(sink)?;
        if sink.no_bp_direct_read_buffer_mut().is_none() {
            return self
                .handle_no_bp_contract_violation(NO_BP_DIRECT_READ_REQUIRED_HARD_STOP)
                .map(|_| ());
        }
        Ok(())
    }

    /// Poll one FastQueue record through a prevalidated direct-read sink.
    ///
    /// This is the certified/lossless DCQ hot-path entry point. Call
    /// `validate_direct_read_sink` once during startup before entering the loop.
    /// It keeps the steady-state path on the direct FastQueue read buffer and
    /// hard-stops instead of falling back to adapter scratch allocation/copy.
    #[inline]
    pub fn poll_once_direct_required(
        &mut self,
        sink: &mut impl NoBpDirectReadSink,
    ) -> Result<bool> {
        if !sink.raw_capture_staging_available() {
            return self.handle_no_bp_contract_violation(RAW_CAPTURE_STAGED_PAYLOAD_HARD_STOP);
        }
        let buffer = sink.no_bp_direct_read_buffer_mut_required();
        let read_status = self.consumer.try_read_status(buffer);
        self.handle_no_bp_direct_read_status(sink, read_status)
    }

    /// Poll one FastQueue record through a startup-validated direct-read sink.
    ///
    /// This variant is for the already-validated capture loop shape where
    /// deterministic runtime guards, not per-record observation deltas, enforce
    /// the no-allocation/no-blocking/no-syscall contract. It keeps the
    /// steady-state path to one FastQueue read, one staging commit, and metric
    /// accounting while preserving the same fail-closed overwrite/error
    /// behavior as `poll_once_direct_required`.
    #[inline]
    pub fn poll_once_direct_required_prevalidated(
        &mut self,
        sink: &mut impl NoBpDirectReadSink,
    ) -> Result<bool> {
        if !sink.raw_capture_staging_available() {
            return self.handle_no_bp_contract_violation(RAW_CAPTURE_STAGED_PAYLOAD_HARD_STOP);
        }
        let buffer = sink.no_bp_direct_read_buffer_mut_required();
        match self.consumer.try_read_status(buffer) {
            Ok(ReadStatus::NoData) => Ok(false),
            Ok(ReadStatus::Record { len }) => {
                self.metrics.fastqueue_ingest_bytes_total = self
                    .metrics
                    .fastqueue_ingest_bytes_total
                    .saturating_add(len as u64);
                sink.commit_no_bp_direct_read_len(len)?;
                Ok(true)
            }
            Err(ReadError::Overflow | ReadError::OverflowAfter) => self.handle_overwrite_error(0),
            Err(ReadError::InvalidSize) => self.handle_invalid_size_error(0),
            Err(ReadError::OutputTooSmall { .. }) => self.handle_output_too_small_error(),
        }
    }

    /// Peek a current FastQueue payload prefix without advancing the consumer.
    #[inline]
    pub fn peek_payload_prefix_prevalidated(
        &mut self,
        out: &mut [u8],
    ) -> Result<Option<NoBpPayloadPrefixPeek>> {
        match self.consumer.try_peek_payload_prefix(out) {
            Ok(fastqueue::PeekStatus::NoData) => Ok(None),
            Ok(fastqueue::PeekStatus::Record {
                len, end_cursor, ..
            }) => Ok(Some(NoBpPayloadPrefixPeek {
                payload_len: len,
                end_cursor,
            })),
            Err(ReadError::Overflow | ReadError::OverflowAfter) => {
                self.handle_overwrite_error(0).map(|_| None)
            }
            Err(ReadError::InvalidSize) => self.handle_invalid_size_error(0).map(|_| None),
            Err(ReadError::OutputTooSmall { .. }) => {
                self.handle_output_too_small_error().map(|_| None)
            }
        }
    }

    /// Peek a current FastQueue payload prefix and return a token for copying the
    /// same validated record after the caller has selected the DCQ staging span.
    #[inline]
    pub fn peek_payload_prefix_copy_cursor_prevalidated(
        &mut self,
        out: &mut [u8],
    ) -> Result<Option<NoBpPayloadPrefixCopyPeek>> {
        match self.consumer.try_peek_payload_prefix_for_copy(out) {
            Ok(fastqueue::PeekCopyStatus::NoData) => Ok(None),
            Ok(fastqueue::PeekCopyStatus::Record {
                len,
                end_cursor,
                copy_token,
                ..
            }) => Ok(Some(NoBpPayloadPrefixCopyPeek {
                payload_len: len,
                end_cursor,
                copy_token,
            })),
            Err(ReadError::Overflow | ReadError::OverflowAfter) => {
                self.handle_overwrite_error(0).map(|_| None)
            }
            Err(ReadError::InvalidSize) => self.handle_invalid_size_error(0).map(|_| None),
            Err(ReadError::OutputTooSmall { .. }) => {
                self.handle_output_too_small_error().map(|_| None)
            }
        }
    }

    /// Revalidate and copy the current FastQueue payload without advancing,
    /// preserving caller-owned stage failures separately from FastQueue data-loss
    /// evidence.
    #[inline]
    pub fn copy_current_payload_copier_prevalidated_fallible<E>(
        &mut self,
        copy_payload: impl FnOnce(usize, fastqueue::PayloadCopier<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<Option<fastqueue::PayloadCopyCommit>, NoBpPayloadCopyError<E>> {
        match self
            .consumer
            .try_copy_payload_with_copier_fallible(copy_payload)
        {
            Ok(commit) => Ok(commit),
            Err(fastqueue::PayloadCopyError::FastQueue(
                ReadError::Overflow | ReadError::OverflowAfter,
            )) => self
                .handle_overwrite_error(0)
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::FastQueue(ReadError::InvalidSize)) => self
                .handle_invalid_size_error(0)
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::FastQueue(ReadError::OutputTooSmall { .. })) => self
                .handle_output_too_small_error()
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::StaleToken) => Err(NoBpPayloadCopyError::Dcq(
                DcqError::HardStop("fastqueue copy token stale in no_bp lane"),
            )),
            Err(fastqueue::PayloadCopyError::Callback(error)) => {
                Err(NoBpPayloadCopyError::Copy(error))
            }
        }
    }

    /// Copy a FastQueue prefix, expose it for route selection, and optionally
    /// copy the same current payload without advancing the FastQueue cursor.
    ///
    /// This is the production `no_bp` route-before-stage handoff. It keeps the
    /// FastQueue cursor parked until the downstream raw stage accepts metadata,
    /// while the underlying FastQueue operation preserves the prefix and
    /// post-copy overwrite checks.
    #[inline]
    pub fn copy_current_payload_prefix_copier_prevalidated_fallible<T, E>(
        &mut self,
        prefix_out: &mut [u8],
        copy_payload: impl FnOnce(
            fastqueue::PayloadPrefix<'_>,
            fastqueue::PayloadCopier<'_>,
        ) -> std::result::Result<fastqueue::PayloadCopyAction<T>, E>,
    ) -> std::result::Result<Option<fastqueue::PayloadCopyOutcome<T>>, NoBpPayloadCopyError<E>>
    {
        match self
            .consumer
            .try_copy_payload_with_prefix_copier_fallible(prefix_out, copy_payload)
        {
            Ok(outcome) => Ok(outcome),
            Err(fastqueue::PayloadCopyError::FastQueue(
                ReadError::Overflow | ReadError::OverflowAfter,
            )) => self
                .handle_overwrite_error(0)
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::FastQueue(ReadError::InvalidSize)) => self
                .handle_invalid_size_error(0)
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::FastQueue(ReadError::OutputTooSmall { .. })) => self
                .handle_output_too_small_error()
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::StaleToken) => Err(NoBpPayloadCopyError::Dcq(
                DcqError::HardStop("fastqueue deferred copy token stale in no_bp lane"),
            )),
            Err(fastqueue::PayloadCopyError::Callback(error)) => {
                Err(NoBpPayloadCopyError::Copy(error))
            }
        }
    }

    /// Copy a FastQueue prefix through a rollback-capable handler without
    /// advancing the FastQueue cursor until downstream metadata accepts it.
    #[inline]
    pub fn copy_current_payload_prefix_handler_prevalidated_fallible<H>(
        &mut self,
        prefix_out: &mut [u8],
        handler: &mut H,
    ) -> std::result::Result<
        Option<fastqueue::PayloadCopyOutcome<H::Copied>>,
        NoBpPayloadCopyError<H::Error>,
    >
    where
        H: fastqueue::PayloadCopyHandler,
    {
        match self
            .consumer
            .try_copy_payload_with_prefix_handler_fallible(prefix_out, handler)
        {
            Ok(outcome) => Ok(outcome),
            Err(fastqueue::PayloadCopyError::FastQueue(
                ReadError::Overflow | ReadError::OverflowAfter,
            )) => self
                .handle_overwrite_error(0)
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::FastQueue(ReadError::InvalidSize)) => self
                .handle_invalid_size_error(0)
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::FastQueue(ReadError::OutputTooSmall { .. })) => self
                .handle_output_too_small_error()
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::StaleToken) => Err(NoBpPayloadCopyError::Dcq(
                DcqError::HardStop("fastqueue handler copy token stale in no_bp lane"),
            )),
            Err(fastqueue::PayloadCopyError::Callback(error)) => {
                Err(NoBpPayloadCopyError::Copy(error))
            }
        }
    }

    /// Copy a batch of FastQueue payloads through the production prefix route
    /// handoff without advancing the FastQueue cursor until downstream raw
    /// stages have accepted a contiguous prefix.
    #[inline]
    pub fn copy_current_payload_prefix_copier_batch_prevalidated_fallible<H>(
        &mut self,
        prefix_out: &mut [u8],
        max_records: usize,
        handler: &mut H,
    ) -> std::result::Result<
        fastqueue::PayloadCopyBatchOutcome<H::Terminal>,
        NoBpPayloadCopyError<H::Error>,
    >
    where
        H: fastqueue::PayloadCopyBatchHandler,
    {
        match self
            .consumer
            .try_copy_payload_batch_with_prefix_copier_fallible(prefix_out, max_records, handler)
        {
            Ok(outcome) => Ok(outcome),
            Err(fastqueue::PayloadCopyError::FastQueue(
                ReadError::Overflow | ReadError::OverflowAfter,
            )) => self
                .handle_overwrite_error(0)
                .map(|_| {
                    fastqueue::PayloadCopyBatchOutcome::empty(
                        fastqueue::PayloadCopyBatchTerminal::NoData,
                    )
                })
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::FastQueue(ReadError::InvalidSize)) => self
                .handle_invalid_size_error(0)
                .map(|_| {
                    fastqueue::PayloadCopyBatchOutcome::empty(
                        fastqueue::PayloadCopyBatchTerminal::NoData,
                    )
                })
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::FastQueue(ReadError::OutputTooSmall { .. })) => self
                .handle_output_too_small_error()
                .map(|_| {
                    fastqueue::PayloadCopyBatchOutcome::empty(
                        fastqueue::PayloadCopyBatchTerminal::NoData,
                    )
                })
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::StaleToken) => Err(NoBpPayloadCopyError::Dcq(
                DcqError::HardStop("fastqueue batched deferred copy token stale in no_bp lane"),
            )),
            Err(fastqueue::PayloadCopyError::Callback(error)) => {
                Err(NoBpPayloadCopyError::Copy(error))
            }
        }
    }

    /// Copy a payload previously selected by
    /// `peek_payload_prefix_copy_cursor_prevalidated` without repeating
    /// FastQueue record-header validation.
    #[inline]
    pub fn copy_peeked_payload_copier_prevalidated(
        &mut self,
        copy_token: fastqueue::PayloadPrefixCopyToken,
        copy_payload: impl FnOnce(
            usize,
            fastqueue::PayloadCopier<'_>,
        ) -> std::result::Result<(), ReadError>,
    ) -> Result<Option<fastqueue::PayloadCopyCommit>> {
        match self
            .consumer
            .try_copy_peeked_payload_with_copier(copy_token, copy_payload)
        {
            Ok(commit) => Ok(Some(commit)),
            Err(ReadError::Overflow | ReadError::OverflowAfter) => {
                self.handle_overwrite_error(0).map(|_| None)
            }
            Err(ReadError::InvalidSize) => self.handle_invalid_size_error(0).map(|_| None),
            Err(ReadError::OutputTooSmall { .. }) => {
                self.handle_output_too_small_error().map(|_| None)
            }
        }
    }

    /// Copy a payload previously selected by
    /// `peek_payload_prefix_copy_cursor_prevalidated` without repeating
    /// FastQueue record-header validation, preserving caller-owned stage
    /// failures separately from FastQueue data-loss evidence.
    #[inline]
    pub fn copy_peeked_payload_copier_prevalidated_fallible<E>(
        &mut self,
        copy_token: fastqueue::PayloadPrefixCopyToken,
        copy_payload: impl FnOnce(usize, fastqueue::PayloadCopier<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<Option<fastqueue::PayloadCopyCommit>, NoBpPayloadCopyError<E>> {
        match self
            .consumer
            .try_copy_peeked_payload_with_copier_fallible(copy_token, copy_payload)
        {
            Ok(commit) => Ok(Some(commit)),
            Err(fastqueue::PayloadCopyError::FastQueue(
                ReadError::Overflow | ReadError::OverflowAfter,
            )) => self
                .handle_overwrite_error(0)
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::FastQueue(ReadError::InvalidSize)) => self
                .handle_invalid_size_error(0)
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::FastQueue(ReadError::OutputTooSmall { .. })) => self
                .handle_output_too_small_error()
                .map(|_| None)
                .map_err(NoBpPayloadCopyError::Dcq),
            Err(fastqueue::PayloadCopyError::StaleToken) => Err(NoBpPayloadCopyError::Dcq(
                DcqError::HardStop("fastqueue copy token stale in no_bp lane"),
            )),
            Err(fastqueue::PayloadCopyError::Callback(error)) => {
                Err(NoBpPayloadCopyError::Copy(error))
            }
        }
    }

    /// Commit a previously copied FastQueue payload and account ingest bytes.
    #[inline]
    pub fn commit_payload_copy_prevalidated(
        &mut self,
        commit: fastqueue::PayloadCopyCommit,
    ) -> usize {
        let len = commit.len();
        let committed_len = self.consumer.commit_payload_copy(commit);
        debug_assert_eq!(committed_len, len);
        self.metrics.fastqueue_ingest_bytes_total = self
            .metrics
            .fastqueue_ingest_bytes_total
            .saturating_add(committed_len as u64);
        committed_len
    }

    /// Commit a previously accepted FastQueue payload-copy batch and account
    /// ingest bytes in one hot-path update.
    #[inline]
    pub fn commit_payload_copy_batch_prevalidated(
        &mut self,
        commit: fastqueue::PayloadCopyBatchCommit,
    ) -> fastqueue::PayloadCopyBatchCommitStats {
        let stats = self.consumer.commit_payload_copy_batch(commit);
        self.metrics.fastqueue_ingest_bytes_total = self
            .metrics
            .fastqueue_ingest_bytes_total
            .saturating_add(stats.payload_bytes_total);
        stats
    }

    /// Poll one FastQueue record while skipping the payload copy.
    ///
    /// This is a benchmark-only diagnostic entry point for decomposing
    /// FastQueue header/poll/cursor cost from payload-copy and DCQ staging cost.
    /// It preserves FastQueue overwrite/invalid-size handling and updates ingest
    /// byte accounting, but it does not produce a DCQ-owned staged payload and
    /// must not be used as a capture boundary.
    #[inline]
    pub fn poll_once_skip_payload_for_benchmark(&mut self) -> Result<Option<usize>> {
        match self.consumer.try_skip_status() {
            Ok(ReadStatus::NoData) => Ok(None),
            Ok(ReadStatus::Record { len }) => {
                self.metrics.fastqueue_ingest_bytes_total = self
                    .metrics
                    .fastqueue_ingest_bytes_total
                    .saturating_add(len as u64);
                Ok(Some(len))
            }
            Err(ReadError::Overflow | ReadError::OverflowAfter) => {
                self.handle_overwrite_error(0).map(|_| None)
            }
            Err(ReadError::InvalidSize) => self.handle_invalid_size_error(0).map(|_| None),
            Err(ReadError::OutputTooSmall { .. }) => {
                self.handle_output_too_small_error().map(|_| None)
            }
        }
    }

    fn handle_no_bp_direct_read_status(
        &mut self,
        sink: &mut impl RawCaptureSink,
        read_status: std::result::Result<ReadStatus, ReadError>,
    ) -> Result<bool> {
        match read_status {
            Ok(ReadStatus::NoData) => Ok(false),
            Ok(ReadStatus::Record { len }) => {
                let observation_before = self.capture_sink_hot_path_observation(sink)?;
                self.metrics.fastqueue_ingest_bytes_total = self
                    .metrics
                    .fastqueue_ingest_bytes_total
                    .saturating_add(len as u64);
                sink.commit_no_bp_direct_read_len(len)?;
                let observation_after = self.capture_sink_hot_path_observation(sink)?;
                self.validate_sink_hot_path_observation_delta(
                    observation_before,
                    observation_after,
                )?;
                Ok(true)
            }
            Err(ReadError::Overflow | ReadError::OverflowAfter) => self.handle_overwrite_error(0),
            Err(ReadError::InvalidSize) => self.handle_invalid_size_error(0),
            Err(ReadError::OutputTooSmall { .. }) => self.handle_output_too_small_error(),
        }
    }

    #[cold]
    #[inline(never)]
    fn record_fastqueue_overwrite(&mut self, sampled_overwrite_lag_bytes: u64) {
        let overwrite_lag_bytes = self
            .consumer
            .last_resync_lag_bytes_snapshot()
            .max(sampled_overwrite_lag_bytes);
        self.metrics.fastqueue_overwrite_events_total = self
            .metrics
            .fastqueue_overwrite_events_total
            .saturating_add(1);
        self.metrics.fastqueue_overwritten_bytes_total = self
            .metrics
            .fastqueue_overwritten_bytes_total
            .saturating_add(overwrite_lag_bytes);
        self.metrics.fastqueue_consumer_overwrite_lag_bytes = overwrite_lag_bytes;
    }

    #[cold]
    #[inline(never)]
    fn handle_overwrite_error(&mut self, overwrite_lag_bytes: u64) -> Result<bool> {
        self.record_fastqueue_overwrite(overwrite_lag_bytes);
        Err(DcqError::HardStop(
            "fastqueue overflow/overwrite detected in no_bp lane",
        ))
    }

    #[cold]
    #[inline(never)]
    fn handle_invalid_size_error(&mut self, overwrite_lag_bytes: u64) -> Result<bool> {
        self.metrics.fastqueue_invalid_size_total =
            self.metrics.fastqueue_invalid_size_total.saturating_add(1);
        self.record_fastqueue_overwrite(overwrite_lag_bytes);
        Err(DcqError::HardStop(
            "fastqueue invalid-size detected in no_bp lane",
        ))
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn handle_output_too_small_error(&mut self) -> Result<bool> {
        Err(DcqError::HardStop(
            "fastqueue output buffer capacity breach detected in no_bp lane",
        ))
    }

    #[cold]
    #[inline(never)]
    fn handle_no_bp_contract_violation(&mut self, reason: &'static str) -> Result<bool> {
        self.record_no_bp_contract_violation_unless_overwritten()?;
        Err(DcqError::HardStop(reason))
    }

    #[cold]
    #[inline(never)]
    fn record_no_bp_contract_violation_unless_overwritten(&mut self) -> Result<()> {
        let (committed_lag_bytes, overwrite_lag_bytes) = self.consumer.lag_bytes_snapshot();
        self.metrics.fastqueue_consumer_lag_bytes = committed_lag_bytes;
        self.metrics.fastqueue_consumer_overwrite_lag_bytes = overwrite_lag_bytes;
        if overwrite_lag_bytes > self.queue_bytes {
            return self.handle_overwrite_error(overwrite_lag_bytes).map(|_| ());
        }
        self.record_no_bp_contract_violation();
        Ok(())
    }

    fn capture_sink_hot_path_observation(
        &mut self,
        sink: &impl RawCaptureSink,
    ) -> Result<NoBpHotPathRuntimeObservation> {
        match sink.no_bp_hot_path_runtime_observation() {
            Some(observation) => Ok(observation),
            None => self.handle_missing_sink_hot_path_observation(),
        }
    }

    pub(crate) fn validate_sink_hot_path_observation_delta(
        &mut self,
        before: NoBpHotPathRuntimeObservation,
        after: NoBpHotPathRuntimeObservation,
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
    fn record_no_bp_contract_violation(&mut self) {
        self.metrics.dcq_ingest_contract_violations_total = self
            .metrics
            .dcq_ingest_contract_violations_total
            .saturating_add(1);
    }

    #[cold]
    #[inline(never)]
    fn handle_missing_sink_hot_path_observation(
        &mut self,
    ) -> Result<NoBpHotPathRuntimeObservation> {
        self.record_no_bp_contract_violation();
        Err(DcqError::HardStop(
            "no_bp sink strict contract requires runtime observation counters",
        ))
    }

    #[cold]
    #[inline(never)]
    fn handle_sink_hot_path_allocation_observed(&mut self) -> Result<()> {
        self.record_no_bp_contract_violation();
        Err(DcqError::HardStop(
            "no_bp sink observed allocation on hot-path append",
        ))
    }

    #[cold]
    #[inline(never)]
    fn handle_sink_hot_path_blocking_observed(&mut self) -> Result<()> {
        self.record_no_bp_contract_violation();
        Err(DcqError::HardStop(
            "no_bp sink observed blocking on hot-path append",
        ))
    }

    #[cold]
    #[inline(never)]
    fn handle_sink_hot_path_syscall_observed(&mut self) -> Result<()> {
        self.record_no_bp_contract_violation();
        Err(DcqError::HardStop(
            "no_bp sink observed syscall on hot-path append",
        ))
    }
}
