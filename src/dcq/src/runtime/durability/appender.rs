use super::*;

mod completion;
mod payloads;
mod raw;
mod records;
mod submission;
pub(super) mod writeback;

pub use self::raw::RuntimeRawPayloadPendingStage;

use self::writeback::RuntimeWritebackWorker;
use crate::append::{resolve_crc32c_append_dispatch, validate_single_pass_crc_dispatch};

const CAPTURE_HINT_COMMIT_PROGRESS_SNAPSHOT_SPINS: u32 = 8;

impl RuntimeDurabilityAppender {
    #[inline]
    fn ensure_local_release_open(&self) -> Result<()> {
        if let Some(stop) = &self.local_release_expiry {
            return Err(stop.error());
        }
        Ok(())
    }

    /// Return the settings used to start this appender and its barrier worker.
    pub fn runtime_barrier_config_for_diagnostics(&self) -> RuntimeRawBarrierEffectiveConfig {
        *self.barrier_config
    }

    /// Test the identity of a failed completion before inspecting the
    /// registered queue cohort. A simultaneous maintenance failure cannot match.
    #[cfg(target_os = "linux")]
    #[cold]
    pub fn matches_queue_rejection(&self, error: &DcqError) -> bool {
        self.mapped_segment
            .writes
            .as_ref()
            .is_some_and(|w| w.rejected_by(error))
    }

    /// Identify the exact failed raw cohort only after a registered queue
    /// rejected it before explicit writeback. The marker was written before
    /// dispatch and recovery must examine it even without a fence receipt.
    /// This neither authorizes another writer nor advances a durable cursor.
    #[cfg(target_os = "linux")]
    #[cold]
    pub fn stopped_raw_queue_cohort(
        &self,
        selection: &crate::LinuxAppenderSegment,
    ) -> Option<(u64, u64)> {
        let mapped = self.mapped_segment.writes.as_ref()?;
        let (first, last) = selection.stopped_before_writeback(mapped)?;
        if self.next_completion_group_id != first
            || self.open_raw_block.is_some()
            || !self.pending_barrier_requests.is_empty()
            || self.submitted_but_not_pending_commit_count()
                != last.checked_sub(first)?.checked_add(1)?
            || !self.ready_commits.is_empty()
            || !self.ordered_completions.is_empty()
        {
            return None;
        }
        Some((first, last))
    }

    /// Kernel thread observed before the barrier worker startup receipt.
    /// This identifies a sample source and does not attest worker liveness.
    #[cfg(target_os = "linux")]
    pub fn barrier_worker_tid_for_diagnostics(&self) -> Option<u32> {
        self.barrier_worker.phase_state.worker_tid.get().copied()
    }

    /// Sample a failed raw commit for diagnostics. Only ordered completion
    /// and recovered CommitMarkers establish durability.
    #[cold]
    pub fn commit_failure_snapshot(&self) -> serde_json::Value {
        let mut report = self.commit_progress_at_read();
        if let Some(first) = self.local_release_expiry.as_deref() {
            let key = if first.waited_for_prior {
                "first_follower_expiry"
            } else {
                "first_local_release_expiry"
            };
            report[key] = first.evidence.clone();
        }
        report
    }

    // This is a bounded observation over racing clocks, not a second completion reader.
    #[cold]
    fn commit_progress_at_read(&self) -> serde_json::Value {
        #[cfg(target_os = "linux")]
        let tid = self.barrier_worker_tid_for_diagnostics();
        #[cfg(not(target_os = "linux"))]
        let tid = None::<u32>;
        let phase = self.barrier_in_flight_phase_snapshot_for_diagnostics();
        let head = self.pending_barrier_requests.front();
        #[cfg(target_os = "linux")]
        let physical = self
            .mapped_segment
            .writes
            .as_ref()
            .map(|w| w.failure_snapshot());
        #[cfg(not(target_os = "linux"))]
        let physical = None::<serde_json::Value>;
        serde_json::json!({
            "barrier_tid": tid,
            "next_ordered_group": self.next_completion_group_id,
            "in_flight": self.in_flight_commit_count(),
            "pending": self.pending_commit_intent_count(),
            "issued_not_pending": self.submitted_but_not_pending_commit_count(),
            "ordered_buffer": self.ordered_completions.len(),
            "ready_buffer": self.ready_commits.len(),
            "worker_completion_queue": self.barrier_worker.completion_rx.len(),
            "first_pending_group": head.map(|r| r.submitted.group_id),
            "residence_ns": head.map(|r| runtime_elapsed_ns(r.residence_started_at)),
            "residence_limit_ns": self.commit_intent_max_residence_ns,
            "deadline_age_ns": head.map(|r| runtime_elapsed_ns(r.deadline_started_at)),
            "deadline_budget_ns": head.map(|r| r.deadline_budget_ns),
            "guard_ns": self.barrier_deadline_guard_ns,
            "single_flight": self.single_flight_conveyor,
            "writeback_precondition": self.preconditioned_single_flight_conveyor,
            "worker_phase_code": (phase.enabled && phase.stable).then_some(phase.phase_code),
            "physical": physical,
        })
    }

    /// Include writes that have not yet reached the commit-intent queue.
    pub fn has_pending_device_writes(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.mapped_segment
                .writes
                .as_ref()
                .is_some_and(|w| w.has_pending_work())
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Create a runtime durability appender for one segment.
    pub fn new(
        segment_path: &Path,
        append_limits: AppendLimits,
        barrier_backend: BarrierBackend,
        state: RuntimeDurabilityState,
    ) -> Result<Self> {
        let pretouch_config =
            RuntimeMappedSegmentPretouchConfig::from_append_limits(append_limits)?;
        Self::new_with_pretouch_config(
            segment_path,
            append_limits,
            barrier_backend,
            state,
            pretouch_config,
        )
    }

    /// Create a runtime durability appender with an explicit pretouch policy.
    pub fn new_with_pretouch_config(
        segment_path: &Path,
        append_limits: AppendLimits,
        barrier_backend: BarrierBackend,
        state: RuntimeDurabilityState,
        pretouch_config: RuntimeMappedSegmentPretouchConfig,
    ) -> Result<Self> {
        let runtime_append_policy = SealRuntimePolicy::cold_path()
            .with_selected_crc_kernel_family(select_crc_kernel_family(false)?);
        Self::new_with_pretouch_config_and_runtime_policy(
            segment_path,
            append_limits,
            barrier_backend,
            state,
            pretouch_config,
            runtime_append_policy,
        )
    }

    /// Create a runtime durability appender with an explicit pretouch and append policy.
    pub fn new_with_pretouch_config_and_runtime_policy(
        segment_path: &Path,
        append_limits: AppendLimits,
        barrier_backend: BarrierBackend,
        state: RuntimeDurabilityState,
        pretouch_config: RuntimeMappedSegmentPretouchConfig,
        runtime_append_policy: SealRuntimePolicy,
    ) -> Result<Self> {
        Self::new_with_pretouch_config_runtime_policy_and_barrier_queue_capacity_override(
            segment_path,
            append_limits,
            barrier_backend,
            state,
            pretouch_config,
            runtime_append_policy,
            None,
        )
    }

    /// Create a runtime durability appender with an explicit barrier queue capacity.
    ///
    /// This is a cold open-time control for diagnostics and bounded test fixtures.
    /// Production callers should prefer
    /// [`Self::new_with_pretouch_config_and_runtime_policy`] unless their
    /// resolved runtime profile explicitly owns the capacity value.
    pub fn new_with_pretouch_config_runtime_policy_and_barrier_queue_capacity(
        segment_path: &Path,
        append_limits: AppendLimits,
        barrier_backend: BarrierBackend,
        state: RuntimeDurabilityState,
        pretouch_config: RuntimeMappedSegmentPretouchConfig,
        runtime_append_policy: SealRuntimePolicy,
        barrier_queue_capacity: usize,
    ) -> Result<Self> {
        Self::new_with_pretouch_config_runtime_policy_and_barrier_queue_capacity_override(
            segment_path,
            append_limits,
            barrier_backend,
            state,
            pretouch_config,
            runtime_append_policy,
            Some(barrier_queue_capacity),
        )
    }

    fn new_with_pretouch_config_runtime_policy_and_barrier_queue_capacity_override(
        segment_path: &Path,
        append_limits: AppendLimits,
        barrier_backend: BarrierBackend,
        state: RuntimeDurabilityState,
        pretouch_config: RuntimeMappedSegmentPretouchConfig,
        runtime_append_policy: SealRuntimePolicy,
        barrier_queue_capacity_override: Option<usize>,
    ) -> Result<Self> {
        if state.next_group_id == 0 {
            return Err(DcqError::FailClosed(
                "runtime durability state requires next_group_id > 0",
            ));
        }
        validate_single_pass_crc_dispatch(append_limits, runtime_append_policy)?;
        let runtime_raw_append_policy = SealRuntimePolicy {
            warmup_complete: true,
            dcq_kind: Some(DcqKind::Raw),
            ..runtime_append_policy
        };
        let runtime_crc32c_append_dispatch = resolve_crc32c_append_dispatch(runtime_append_policy);
        let runtime_durability_timing_enabled = crate::barrier::runtime_durability_timing_enabled();
        let header = read_segment_header(segment_path)?;
        let max_committable_end = header
            .capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        let mut state = state;
        if state.reserved_end_bytes == 0 {
            state.reserved_end_bytes = state.committed_end_bytes;
        }
        if state.written_end_bytes == 0 {
            state.written_end_bytes = state.committed_end_bytes;
        }
        if state.barrier_submitted_end_bytes == 0 {
            state.barrier_submitted_end_bytes = state.committed_end_bytes;
        }
        if state.committed_end_bytes < DATA_START as u64
            || state.committed_end_bytes > max_committable_end
        {
            return Err(DcqError::FailClosed(
                "runtime durability state committed_end_bytes outside segment bounds",
            ));
        }
        if state.reserved_end_bytes < state.committed_end_bytes
            || state.written_end_bytes < state.committed_end_bytes
            || state.barrier_submitted_end_bytes < state.committed_end_bytes
            || state.reserved_end_bytes != state.written_end_bytes
            || state.written_end_bytes != state.barrier_submitted_end_bytes
            || state.barrier_submitted_end_bytes > max_committable_end
        {
            return Err(DcqError::FailClosed(
                "runtime durability async byte cursors must start at committed segment boundary",
            ));
        }
        if state.candidate_disposition_seq_next > state.committed_candidate_seq {
            return Err(DcqError::FailClosed(
                "runtime durability state candidate_disposition_seq_next exceeds committed_candidate_seq",
            ));
        }
        if state.committed_replay_seq_next > state.candidate_disposition_seq_next {
            return Err(DcqError::FailClosed(
                "runtime durability state committed_replay_seq_next exceeds candidate_disposition_seq_next",
            ));
        }
        let thread_label = segment_path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("segment");
        let mut mapped_segment = RuntimeMappedSegment::open(
            segment_path,
            header.capacity_bytes,
            state.reserved_end_bytes,
            pretouch_config,
        )?;
        mapped_segment.prepare_activation(segment_path, &header, &state)?;
        let commit_progress = Arc::new(CommitProgress::new(
            state.next_group_id.saturating_sub(1),
            state.committed_end_bytes,
        ));
        let barrier_queue_capacity = match barrier_queue_capacity_override {
            Some(capacity) => validate_runtime_barrier_queue_capacity(capacity)?,
            None => runtime_barrier_queue_capacity()?,
        };
        #[cfg(target_os = "linux")]
        if let Some(map) = &mapped_segment.writes {
            map.set_capacity(barrier_queue_capacity)?;
        }
        let barrier_config =
            config::runtime_barrier_config(header.dcq_kind, barrier_queue_capacity)?;
        let RuntimeRawBarrierEffectiveConfig {
            barrier_max_coalesce,
            barrier_deadline_guard_ns,
            commit_intent_batching,
            commit_intent_max_residence_ns,
            single_flight_conveyor,
            preconditioned_single_flight_conveyor,
            ..
        } = barrier_config;
        // A pending stage can outlive a writer, even if a new mapping reuses its address.
        static NEXT_WRITER: AtomicU64 = AtomicU64::new(1);
        let raw_writer_id = NEXT_WRITER
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| DcqError::HardStop("raw writer identity exhausted"))?;
        let barrier_worker = RuntimeBarrierWorker::spawn(
            thread_label,
            segment_path.to_path_buf(),
            commit_progress.clone(),
            single_flight_conveyor && !preconditioned_single_flight_conveyor,
            barrier_queue_capacity,
            barrier_max_coalesce,
            barrier_config.barrier_ready_backlog_max_groups,
            barrier_config.barrier_coalesce_wait_ns,
            barrier_config.barrier_pre_enqueue_deadline_budget_ns,
            barrier_config.barrier_enqueue_deadline_budget_ns,
            barrier_deadline_guard_ns,
            barrier_config.barrier_prefence_max_wait_ns,
            barrier_config.barrier_recv_spin_ns,
        )?;
        let writeback_worker = if barrier_config.writeback_conveyor_enabled {
            crate::barrier::record_writeback_completed_end(
                segment_path,
                state.committed_end_bytes,
            )?;
            Some(RuntimeWritebackWorker::spawn(
                thread_label,
                segment_path.to_path_buf(),
                barrier_queue_capacity,
                state.committed_end_bytes,
            )?)
        } else {
            None
        };
        let pending_barrier_request_capacity = Self::pending_barrier_request_capacity_for_profile(
            header.dcq_kind,
            single_flight_conveyor,
            preconditioned_single_flight_conveyor,
            barrier_queue_capacity,
            barrier_max_coalesce,
        );
        let replay_admission_payload_capacity = if header.dcq_kind == DcqKind::Candidate {
            records::replay_admission_metadata_scratch_capacity(append_limits)
        } else {
            0
        };
        Ok(Self {
            segment_path: segment_path.to_path_buf(),
            segment_capacity_bytes: header.capacity_bytes,
            append_limits,
            runtime_append_policy,
            runtime_raw_append_policy,
            runtime_crc32c_append_dispatch,
            runtime_durability_timing_enabled,
            barrier_backend,
            barrier_queue_capacity,
            barrier_max_coalesce,
            barrier_deadline_guard_ns,
            commit_intent_max_residence_ns,
            local_release_expiry: None,
            barrier_config: Box::new(barrier_config),
            commit_intent_batching,
            single_flight_conveyor,
            preconditioned_single_flight_conveyor,
            barrier_worker,
            writeback_worker,
            submitted_candidate_seq: state.committed_candidate_seq,
            submitted_candidate_disposition_seq_next: state.candidate_disposition_seq_next,
            submitted_replay_seq: state.committed_replay_seq_next,
            submitted_raw_disposition_seq_next: state.raw_disposition_seq_next,
            next_completion_group_id: state.next_group_id,
            ordered_completions: VecDeque::with_capacity(barrier_queue_capacity),
            ready_commits: VecDeque::with_capacity(barrier_queue_capacity),
            in_flight_submitted_at: VecDeque::with_capacity(barrier_queue_capacity),
            pending_barrier_requests: VecDeque::with_capacity(pending_barrier_request_capacity),
            last_commit_intent_submitted_at: None,
            state,
            commit_progress,
            mapped_segment,
            open_raw_block: None,
            raw_writer_id,
            raw_fill_revision: 0,
            records_region: Vec::with_capacity(append_limits.records_bytes_max as usize),
            block_bytes: Vec::with_capacity(append_limits.block_bytes_total_max as usize),
            replay_admission_payloads: Vec::with_capacity(replay_admission_payload_capacity),
        })
    }

    /// Return the resolved runtime barrier queue capacity for diagnostics.
    ///
    /// The value is an open-time configuration snapshot. It is not a durability
    /// cursor and must not be used as replay, retention, or commit authority.
    pub fn runtime_barrier_queue_capacity_for_diagnostics(&self) -> usize {
        self.barrier_queue_capacity
    }

    #[inline(always)]
    pub(super) fn runtime_seal_policy(&self, dcq_kind: DcqKind) -> SealRuntimePolicy {
        SealRuntimePolicy {
            warmup_complete: true,
            dcq_kind: Some(dcq_kind),
            ..self.runtime_append_policy
        }
    }

    #[inline(always)]
    pub(super) fn runtime_crc32c_append_dispatch(&self) -> CrcAppendDispatch {
        self.runtime_crc32c_append_dispatch
    }

    pub(crate) fn pending_barrier_request_capacity_for_profile(
        dcq_kind: DcqKind,
        single_flight_conveyor: bool,
        preconditioned_single_flight_conveyor: bool,
        barrier_queue_capacity: usize,
        barrier_max_coalesce: usize,
    ) -> usize {
        if single_flight_conveyor
            && (preconditioned_single_flight_conveyor || dcq_kind == DcqKind::Candidate)
        {
            barrier_queue_capacity
        } else {
            barrier_max_coalesce.max(1)
        }
    }

    #[inline(always)]
    pub(super) fn runtime_timing_start(&self) -> RuntimeTimingStart {
        RuntimeTimingStart::capture_if(self.runtime_durability_timing_enabled)
    }

    #[inline(always)]
    fn ensure_deque_spare<T>(queue: &VecDeque<T>, error: DcqError) -> Result<()> {
        if queue.len() < queue.capacity() {
            Ok(())
        } else {
            Err(error)
        }
    }

    #[inline(always)]
    pub(super) fn ensure_in_flight_submitted_at_spare(&self) -> Result<()> {
        Self::ensure_deque_spare(
            &self.in_flight_submitted_at,
            DcqError::BarrierPressure(crate::BarrierPressure::Timing),
        )
    }

    #[inline(always)]
    pub(super) fn ensure_commit_intent_enqueue_spare(&self) -> Result<()> {
        self.ensure_in_flight_submitted_at_spare()?;
        if self.single_flight_conveyor || self.commit_intent_batching {
            Self::ensure_deque_spare(
                &self.pending_barrier_requests,
                DcqError::BarrierPressure(crate::BarrierPressure::Pending),
            )?;
        }
        Ok(())
    }

    #[inline(always)]
    pub(super) fn push_pending_barrier_request(
        &mut self,
        request: RuntimeBarrierRequest,
    ) -> Result<()> {
        Self::ensure_deque_spare(
            &self.in_flight_submitted_at,
            DcqError::BarrierPressure(crate::BarrierPressure::Timing),
        )?;
        Self::ensure_deque_spare(
            &self.pending_barrier_requests,
            DcqError::BarrierPressure(crate::BarrierPressure::Pending),
        )?;
        self.in_flight_submitted_at.push_back(request.submitted_at);
        self.pending_barrier_requests.push_back(request);
        Ok(())
    }

    #[inline(always)]
    pub(super) fn ensure_ordered_completion_spare(&self) -> Result<()> {
        Self::ensure_deque_spare(
            &self.ordered_completions,
            DcqError::ResourceExhausted("RAW_BARRIER_ORDERED_COMPLETION_RING_STARVED: runtime ordered completion queue would grow"),
        )
    }

    #[inline(always)]
    pub(super) fn ensure_ready_commit_spare(&self) -> Result<()> {
        Self::ensure_deque_spare(
            &self.ready_commits,
            DcqError::ResourceExhausted(
                "RAW_BARRIER_READY_COMMIT_RING_STARVED: runtime ready commit queue would grow",
            ),
        )
    }

    /// Snapshot resolved mapped-segment pretouch policy and progress.
    #[inline]
    pub fn pretouch_snapshot(&self) -> RuntimeMappedSegmentPretouchSnapshot {
        self.mapped_segment.pretouch_snapshot()
    }

    /// Return the latest committed durability state.
    pub const fn state(&self) -> RuntimeDurabilityState {
        self.state
    }

    /// Return the next candidate sequence after all submitted NORMALIZED_DBN
    /// groups, including groups not yet durably completed.
    pub const fn submitted_candidate_seq(&self) -> u64 {
        self.submitted_candidate_seq
    }

    /// Return the next terminalized candidate sequence after all submitted
    /// replay-admission metadata groups, including groups not yet durably
    /// completed.
    pub const fn submitted_candidate_disposition_seq_next(&self) -> u64 {
        self.submitted_candidate_disposition_seq_next
    }

    /// Return the next replay sequence after all submitted replay-admission
    /// metadata groups, including groups not yet durably completed.
    pub const fn submitted_replay_seq(&self) -> u64 {
        self.submitted_replay_seq
    }

    /// Return raw records copied into DCQ staging or submitted to a raw barrier.
    pub fn staged_raw_disposition_seq_next(&self) -> u64 {
        self.submitted_raw_disposition_seq_next.saturating_add(
            self.open_raw_block
                .as_ref()
                .map(|block| u64::from(block.record_count))
                .unwrap_or(0),
        )
    }

    /// Return raw records sealed and submitted to the async barrier lane.
    pub const fn submitted_raw_disposition_seq_next(&self) -> u64 {
        self.submitted_raw_disposition_seq_next
    }

    /// Return the number of consecutive barrier request pairs coalesced behind
    /// one durability fence by this appender's barrier worker.
    pub fn barrier_coalesced_pairs(&self) -> u64 {
        self.barrier_worker.coalesced_pairs()
    }

    /// Return a diagnostic-only snapshot of the runtime barrier worker phase.
    ///
    /// The snapshot is not a durability cursor and must not be used to advance
    /// replay, retention, ACK, or committed-state authority.
    pub fn barrier_in_flight_phase_snapshot_for_diagnostics(
        &self,
    ) -> PreparedBarrierInFlightSnapshot {
        self.barrier_worker.in_flight_phase_snapshot()
    }

    /// Return whether the async barrier worker has observed a failed barrier.
    #[cfg(feature = "failpoints")]
    pub fn barrier_worker_failed_for_test(&self) -> bool {
        self.barrier_worker.failed.load(Ordering::Acquire)
    }

    /// Rebind an unused empty prepared segment to an active partition state.
    ///
    /// This is used by callers that prepare the next segment off the ingest
    /// lane, then swap it in only after the current segment reaches a clean
    /// committed boundary. The existing barrier worker and checkpoint handles
    /// stay pinned to this segment path; only the empty in-memory cursors are
    /// reset to the supplied monotonic partition state.
    pub fn activate_empty_segment_state(
        &mut self,
        mut state: RuntimeDurabilityState,
    ) -> Result<()> {
        if self.has_in_flight_commits()
            || !self.ordered_completions.is_empty()
            || !self.ready_commits.is_empty()
            || self.open_raw_block.is_some()
        {
            return Err(DcqError::FailClosed(
                "runtime durability prepared segment activation requires an idle appender",
            ));
        }
        if self.state.reserved_end_bytes != DATA_START as u64
            || self.state.written_end_bytes != DATA_START as u64
            || self.state.barrier_submitted_end_bytes != DATA_START as u64
            || self.state.committed_end_bytes != DATA_START as u64
        {
            return Err(DcqError::FailClosed(
                "runtime durability prepared segment activation requires an empty appender",
            ));
        }
        if state.next_group_id == 0 {
            return Err(DcqError::FailClosed(
                "runtime durability state requires next_group_id > 0",
            ));
        }
        let max_committable_end = self
            .segment_capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        state.reserved_end_bytes = DATA_START as u64;
        state.written_end_bytes = DATA_START as u64;
        state.barrier_submitted_end_bytes = DATA_START as u64;
        state.committed_end_bytes = DATA_START as u64;
        if state.committed_end_bytes > max_committable_end {
            return Err(DcqError::FailClosed(
                "runtime durability state committed_end_bytes outside segment bounds",
            ));
        }
        if state.candidate_disposition_seq_next > state.committed_candidate_seq {
            return Err(DcqError::FailClosed(
                "runtime durability state candidate_disposition_seq_next exceeds committed_candidate_seq",
            ));
        }
        if state.committed_replay_seq_next > state.candidate_disposition_seq_next {
            return Err(DcqError::FailClosed(
                "runtime durability state committed_replay_seq_next exceeds candidate_disposition_seq_next",
            ));
        }

        self.submitted_candidate_seq = state.committed_candidate_seq;
        self.submitted_candidate_disposition_seq_next = state.candidate_disposition_seq_next;
        self.submitted_replay_seq = state.committed_replay_seq_next;
        self.submitted_raw_disposition_seq_next = state.raw_disposition_seq_next;
        self.next_completion_group_id = state.next_group_id;
        self.ordered_completions.clear();
        self.ready_commits.clear();
        self.in_flight_submitted_at.clear();
        self.pending_barrier_requests.clear();
        self.last_commit_intent_submitted_at = None;
        self.open_raw_block = None;
        self.records_region.clear();
        self.block_bytes.clear();
        self.commit_progress.publish_release(
            state.next_group_id.saturating_sub(1),
            state.committed_end_bytes,
        );
        if self.writeback_worker.is_some() {
            // Prepared segment activation resets byte cursors to DATA_START for
            // the active generation; the background writeback completed-end cursor must
            // start from the same sealed-data floor.
            // The segment path/generation is held by the existing appender.
            // `record_writeback_completed_end` preserves monotonicity.
            crate::barrier::record_writeback_completed_end(&self.segment_path, DATA_START as u64)?;
            if let Some(writeback_worker) = &self.writeback_worker {
                writeback_worker.reset_runway(DATA_START as u64);
            }
        }
        self.state = state;
        Ok(())
    }

    /// Return volatile bytes reserved/written/submitted but not committed.
    pub fn uncommitted_bytes(&self) -> u64 {
        self.state
            .barrier_submitted_end_bytes
            .saturating_sub(self.state.committed_end_bytes)
    }

    /// Return true when at least one barrier-submitted group is unresolved.
    pub fn has_in_flight_commits(&self) -> bool {
        self.state.barrier_submitted_end_bytes > self.state.committed_end_bytes
    }

    /// Return unresolved submitted commit groups, including completed groups
    /// that have not yet advanced the ordered committed cursor.
    pub fn in_flight_commit_count(&self) -> u64 {
        self.state
            .next_group_id
            .saturating_sub(self.next_completion_group_id)
    }

    /// Return true when the barrier lane has published durable progress that
    /// this appender has not yet consumed through ordered completion.
    ///
    /// This is a polling hint only. It does not advance committed state; callers
    /// must still consume the completion channel and advance the ordered cursor.
    pub fn has_unobserved_barrier_progress(&self) -> bool {
        let (committed_group_id, committed_end_bytes) = self.commit_progress.snapshot_acquire();
        committed_group_id >= self.next_completion_group_id
            && committed_end_bytes > self.state.committed_end_bytes
    }

    /// Non-blocking variant of `has_unobserved_barrier_progress` for capture
    /// lane hints. A concurrent seqlock publication miss is treated as no hint;
    /// ordered completion polling remains responsible for durable progress.
    pub fn has_unobserved_barrier_progress_nonblocking(&self) -> bool {
        let Some((committed_group_id, committed_end_bytes)) = self
            .commit_progress
            .try_snapshot_acquire_bounded(CAPTURE_HINT_COMMIT_PROGRESS_SNAPSHOT_SPINS)
        else {
            return false;
        };
        committed_group_id >= self.next_completion_group_id
            && committed_end_bytes > self.state.committed_end_bytes
    }

    /// Return an advisory token describing whether a bounded async completion
    /// poll can make immediate local progress or release locally-held barrier
    /// issue work.
    ///
    /// This is an advisory hot-path hint only. A progress-available token is not
    /// a durability claim, and a no-progress token only suppresses
    /// opportunistic bounded polling; ordered completion consumption remains the
    /// sole committed-cursor authority.
    pub fn bounded_completion_poll_progress_token_nonblocking(
        &self,
    ) -> RuntimeDurabilityCompletionPollToken {
        let (commit_progress_snapshot_missed, unobserved_commit_progress_available) = self
            .commit_progress
            .try_snapshot_acquire_bounded(CAPTURE_HINT_COMMIT_PROGRESS_SNAPSHOT_SPINS)
            .map_or(
                (true, false),
                |(committed_group_id, committed_end_bytes)| {
                    (
                        false,
                        committed_group_id >= self.next_completion_group_id
                            && committed_end_bytes > self.state.committed_end_bytes,
                    )
                },
            );
        RuntimeDurabilityCompletionPollToken {
            ready_commits_len: self.ready_commits.len(),
            ordered_completions_len: self.ordered_completions.len(),
            completion_or_failure_may_be_observable: self
                .barrier_worker
                .completion_or_failure_may_be_observable(),
            commit_progress_snapshot_missed,
            unobserved_commit_progress_available,
            next_completion_group_id: self.next_completion_group_id,
            committed_end_bytes: self.state.committed_end_bytes,
            in_flight_commit_count: self.in_flight_commit_count(),
            pending_barrier_requests_len: self.pending_barrier_requests.len(),
            pending_barrier_front_end_bytes: self
                .pending_barrier_requests
                .front()
                .map_or(0, |request| request.operation.committed_end_bytes),
            writeback_completed_end_bytes: self
                .writeback_worker
                .as_ref()
                .map_or(0, RuntimeWritebackWorker::completed_end_bytes),
            barrier_issue_progress: self.has_barrier_issue_progress(),
            pending_barrier_issue_poll_due: self.has_pending_barrier_issue_poll_due(),
        }
    }

    /// Return true when a bounded async completion poll can make immediate
    /// local progress or release locally-held barrier issue work.
    ///
    /// This is an advisory hot-path hint only. A `true` result is not a
    /// durability claim, and a `false` result only suppresses opportunistic
    /// bounded polling; ordered completion consumption remains the sole
    /// committed-cursor authority.
    pub fn bounded_completion_poll_progress_available_nonblocking(&self) -> bool {
        self.bounded_completion_poll_progress_token_nonblocking()
            .progress_available()
    }

    /// Return true when a bounded async completion poll can observe completed
    /// durability work without relying on local barrier-issue side effects.
    ///
    /// This is an advisory hot-path hint only. A `false` result only suppresses
    /// opportunistic completion polling; ordered completion consumption remains
    /// the sole committed-cursor authority.
    pub fn bounded_completion_observation_available_nonblocking(&self) -> bool {
        self.bounded_completion_poll_progress_token_nonblocking()
            .completion_observation_available()
    }

    #[inline(always)]
    fn has_pending_barrier_issue_poll_due(&self) -> bool {
        if self.pending_barrier_requests.is_empty() {
            return false;
        }
        if self.pending_commit_intent_deadline_due() || self.pending_commit_intent_age_cap_due() {
            return true;
        }
        if !self.single_flight_conveyor {
            return false;
        }
        if self.preconditioned_single_flight_conveyor {
            return false;
        }
        let submitted_not_pending = self.submitted_but_not_pending_commit_count();
        self.pending_commit_intent_release_hint_due(
            submitted_not_pending,
            self.pending_barrier_requests.len(),
            self.barrier_max_coalesce.max(1),
        )
    }

    /// Return true when a locally held single-flight COMMIT intent can now be
    /// released to the barrier worker because its proactive-writeback
    /// precondition is satisfied.
    ///
    /// This is a polling hint only. It does not issue the barrier, advance
    /// committed state, or weaken the writeback-completed-end/fdatasync boundary.
    pub fn has_barrier_issue_progress(&self) -> bool {
        if !self.single_flight_conveyor || self.pending_barrier_requests.is_empty() {
            return false;
        }
        let pending_len = self.pending_barrier_requests.len();
        let target_groups = self.barrier_max_coalesce.max(1);
        let submitted_not_pending = self.submitted_but_not_pending_commit_count();
        if !self.pending_commit_intent_release_hint_due(
            submitted_not_pending,
            pending_len,
            target_groups,
        ) {
            return false;
        };
        if !self.preconditioned_single_flight_conveyor {
            return submitted_not_pending == 0;
        }
        let target_index = if pending_len >= target_groups {
            target_groups.saturating_sub(1)
        } else {
            0
        };
        let Some(request) = self.pending_barrier_requests.get(target_index) else {
            return false;
        };
        self.writeback_completed_end_covers_target(request.operation.committed_end_bytes)
            .unwrap_or(false)
    }

    /// Return true when this appender holds a local single-flight COMMIT
    /// intent that still needs periodic polling to observe writeback readiness
    /// and release the barrier promptly.
    ///
    /// This is a polling hint only. It does not issue the barrier, advance
    /// committed state, or classify the range as captured.
    pub fn has_pending_barrier_issue_work(&self) -> bool {
        if !self.single_flight_conveyor || self.pending_barrier_requests.is_empty() {
            return false;
        }
        let submitted_not_pending = self.submitted_but_not_pending_commit_count();
        if submitted_not_pending == 0 {
            return self.pending_commit_intent_release_hint_due(
                submitted_not_pending,
                self.pending_barrier_requests.len(),
                self.barrier_max_coalesce.max(1),
            );
        }
        self.preconditioned_single_flight_conveyor
            && self.pending_barrier_requests.len() >= self.barrier_max_coalesce.max(1)
    }

    #[inline(always)]
    fn pending_commit_intent_release_hint_due(
        &self,
        submitted_not_pending: u64,
        pending_len: usize,
        target_groups: usize,
    ) -> bool {
        if pending_len >= target_groups {
            return true;
        }
        let partial_release_unbounded = self.commit_intent_max_residence_ns == 0
            && submitted_not_pending == 0
            && self
                .pending_barrier_requests
                .front()
                .is_some_and(|request| request.deadline_budget_ns == 0);
        partial_release_unbounded
    }

    /// Return true when a locally held preconditioned single-flight COMMIT
    /// intent has exceeded the configured residence cap behind an active fence.
    ///
    /// This is still only an issue-work hint. Polling may release a
    /// writeback-ready prefix to the barrier worker, but raw durable state is
    /// published only by ordered completion consumption.
    #[cfg(test)]
    pub fn has_age_capped_pending_barrier_issue_work(&self) -> bool {
        self.single_flight_conveyor
            && self.preconditioned_single_flight_conveyor
            && !self.pending_barrier_requests.is_empty()
            && self.submitted_but_not_pending_commit_count() != 0
            && self.pending_commit_intent_age_cap_due()
    }

    /// Return true when an age-capped partial cohort behind an active fence is
    /// also writeback-ready and can be released by a bounded poll.
    ///
    /// This remains only a barrier-issue hint. The raw durable cursor is still
    /// advanced exclusively by ordered completion consumption.
    #[cfg(test)]
    pub fn has_age_capped_ready_barrier_issue_work(&self) -> bool {
        if !self.has_age_capped_pending_barrier_issue_work() {
            return false;
        }
        let Some(request) = self.pending_barrier_requests.front() else {
            return false;
        };
        self.writeback_completed_end_covers_target(request.operation.committed_end_bytes)
            .unwrap_or(false)
    }

    fn writeback_completed_end_covers_target(&self, target_end_bytes: u64) -> Result<bool> {
        if let Some(writeback_worker) = &self.writeback_worker {
            // In conveyor mode the worker-owned atomic cursor is the production
            // readiness source. Falling back to the global diagnostic registry
            // on misses would put a mutex in the FQ -> raw durable polling path.
            return Ok(writeback_worker.completed_end_covers(target_end_bytes));
        }
        crate::barrier::writeback_completed_end_covers(&self.segment_path, target_end_bytes)
    }

    /// Return the wall-clock age of the oldest unresolved submitted COMMIT
    /// intent or fence. This is diagnostic-only; it does not define committed
    /// state.
    pub fn oldest_in_flight_commit_age_ns(&self) -> u64 {
        self.in_flight_submitted_at
            .front()
            .copied()
            .map(runtime_elapsed_ns)
            .unwrap_or(0)
    }

    /// Return locally batched COMMIT intents that have advanced submitted
    /// state but have not yet been released to the barrier worker.
    pub fn pending_commit_intent_count(&self) -> u64 {
        self.pending_barrier_requests.len() as u64
    }

    /// Return submitted COMMIT intents already released to the barrier worker
    /// but not yet completed into the ordered durable cursor.
    ///
    /// Diagnostic only; this is not a durability cursor and does not advance
    /// committed state.
    pub fn submitted_but_not_pending_commit_count_for_diagnostics(&self) -> u64 {
        self.submitted_but_not_pending_commit_count()
    }

    /// Return the bounded local COMMIT-intent request capacity.
    ///
    /// This is diagnostic-only state used to classify barrier pending-ring
    /// starvation; it is not a durability cursor and does not define committed
    /// state.
    pub fn pending_commit_intent_capacity_for_diagnostics(&self) -> usize {
        self.pending_barrier_requests.capacity()
    }

    /// Return the wall-clock age of the oldest locally batched COMMIT intent.
    pub fn oldest_pending_commit_intent_age_ns(&self) -> u64 {
        self.pending_barrier_requests
            .front()
            .map(|request| runtime_elapsed_ns(request.residence_started_at))
            .unwrap_or(0)
    }

    /// Return how many async barrier submission slots remain before the raw
    /// submit lane must stop accepting additional groups.
    pub fn async_submission_slots_remaining(&self) -> u64 {
        if self.local_release_expiry.is_some() {
            return 0;
        }
        (self.barrier_queue_capacity as u64).saturating_sub(self.in_flight_commit_count())
    }

    /// Poll ordered barrier completions and advance committed state for each
    /// in-order success.
    pub fn poll_completed_commits_into(
        &mut self,
        out: &mut Vec<RuntimeDurabilityCommitCompletion>,
    ) -> Result<usize> {
        self.poll_completed_commits_into_bounded(out, usize::MAX)
    }

    /// Poll ordered barrier completions with a caller-supplied processing bound.
    ///
    /// This preserves the same committed-boundary semantics as
    /// `poll_completed_commits_into`, but lets FQ-readable capture loops cap
    /// the amount of async durability catch-up work done before returning to
    /// FastQueue drain.
    pub fn poll_completed_commits_into_bounded(
        &mut self,
        out: &mut Vec<RuntimeDurabilityCommitCompletion>,
        max_commits: usize,
    ) -> Result<usize> {
        if max_commits == 0 {
            return Ok(0);
        }
        let ready = self.drain_ready_commits_into_bounded(out, max_commits);
        if ready == max_commits {
            return Ok(ready);
        }
        if let Err(error) = self.ensure_local_release_open() {
            // An issued leader can still complete after local admission closes.
            let (disconnected, advanced) =
                self.collect_and_advance_available_completions_into(out, max_commits - ready)?;
            self.ensure_no_missing_barrier_completion_after_disconnect(disconnected)?;
            if ready + advanced != 0 {
                return Ok(ready + advanced);
            }
            self.barrier_worker.ensure_not_failed()?;
            return Err(error);
        }
        // A physical follower can spend its entire residence allowance behind
        // the leader. Recheck eligibility when ordered completion releases it.
        let deadline_waits_for_prior = self.pending_deadline_needs_prior_completion();
        let early_issue = (|| {
            if let Some(worker) = &self.writeback_worker {
                worker.ensure_healthy()?;
            }
            if !deadline_waits_for_prior {
                self.flush_pending_commit_intents_if_deadline_due()?;
            }
            self.flush_pending_commit_intents_if_age_cap_due()
        })();
        let (disconnected, advanced) =
            self.collect_and_advance_available_completions_into(out, max_commits - ready)?;
        self.ensure_no_missing_barrier_completion_after_disconnect(disconnected)?;
        let delivered = ready + advanced;
        if delivered == max_commits && self.submitted_but_not_pending_commit_count() != 0 {
            return Ok(delivered);
        }
        let service = early_issue.and_then(|_| {
            self.barrier_worker.ensure_not_failed()?;
            if deadline_waits_for_prior {
                self.flush_pending_commit_intents_if_deadline_due()?;
            }
            #[cfg(target_os = "linux")]
            if advanced != 0
                && self.single_flight_conveyor
                && !self.preconditioned_single_flight_conveyor
                && self.mapped_segment.writes.is_some()
                && self.submitted_but_not_pending_commit_count() == 0
            {
                self.flush_pending_commit_intents_if_age_cap_due()?;
            }
            self.flush_single_flight_pending_if_issue_ready(
                RuntimeCommitIntentFlushReason::SingleFlightReady,
            )
        });
        if let Err(error) = service {
            // A device result may have arrived between the first drain and a failed
            // issue. Give it its ordered turn within the caller's remaining allowance.
            let (_, additional) =
                self.collect_and_advance_available_completions_into(out, max_commits - delivered)?;
            // Return the proven prefix once. The local stop remains latched
            // for the next poll, even if submission withdrew the expired group.
            if delivered + additional != 0 && self.local_release_expiry.is_some() {
                return Ok(delivered + additional);
            }
            if additional != 0 && delivered + additional == max_commits {
                return Ok(max_commits);
            }
            return Err(error);
        }
        Ok(delivered)
    }

    /// Block until `target_group_id` has completed and been published as
    /// committed. Used by cold/synchronous callers; the no-bp raw drain path
    /// uses `poll_completed_commits_into`.
    pub fn wait_for_commit_group(
        &mut self,
        target_group_id: u64,
    ) -> Result<RuntimeDurabilityCommitCompletion> {
        if self.single_flight_conveyor {
            self.flush_single_flight_pending_if_issue_ready(
                RuntimeCommitIntentFlushReason::WaitForCommit,
            )
            .map_err(|error| self.prior_barrier_error_or(error))?;
        } else {
            self.flush_pending_commit_intents_for_reason(
                RuntimeCommitIntentFlushReason::WaitForCommit,
            )?;
        }
        loop {
            if let Some(target) = self.take_ready_commit(target_group_id) {
                return Ok(target);
            }
            let barrier_disconnected = self.collect_available_completions()?;
            self.advance_ordered_completions()?;
            self.ensure_no_missing_barrier_completion_after_disconnect(barrier_disconnected)?;
            if self.single_flight_conveyor {
                self.flush_single_flight_pending_if_issue_ready(
                    RuntimeCommitIntentFlushReason::WaitForCommit,
                )
                .map_err(|error| self.prior_barrier_error_or(error))?;
                if !self.pending_barrier_requests.is_empty()
                    && self.submitted_but_not_pending_commit_count() == 0
                {
                    self.flush_pending_commit_intents_if_deadline_due()
                        .map_err(|error| self.prior_barrier_error_or(error))?;
                    std::thread::yield_now();
                    continue;
                }
            }
            if let Some(target) = self.take_ready_commit(target_group_id) {
                return Ok(target);
            }
            self.ensure_ordered_completion_spare()?;
            let queued_deadline = self.pending_barrier_requests.front().and_then(|request| {
                (request.deadline_budget_ns > 0)
                    .then(|| {
                        request
                            .deadline_started_at
                            .deadline_after_ns(request.deadline_budget_ns)
                    })
                    .flatten()
            });
            let completion = if let Some(deadline) = queued_deadline {
                match self.barrier_worker.completion_rx.recv_deadline(deadline) {
                    Ok(completion) => completion,
                    Err(barrier_channel::RecvTimeoutError::Timeout) => {
                        self.flush_pending_commit_intents_if_deadline_due()
                            .map_err(|error| self.prior_barrier_error_or(error))?;
                        continue;
                    }
                    Err(barrier_channel::RecvTimeoutError::Disconnected) => {
                        return Err(DcqError::HardStop(
                            "runtime barrier worker dropped completion channel",
                        ));
                    }
                }
            } else {
                self.barrier_worker.recv_completion()?
            };
            self.ordered_completions.push_back(completion);
        }
    }

    /// Record committed NORMALIZED_DBN progress so replay_admission commits can validate range bounds.
    pub fn observe_committed_candidate_seq(&mut self, committed_candidate_seq: u64) -> Result<()> {
        if committed_candidate_seq < self.state.committed_candidate_seq {
            return Err(DcqError::HardStop(
                "committed_candidate_seq regressed in runtime durability appender",
            ));
        }
        if committed_candidate_seq < self.state.candidate_disposition_seq_next {
            return Err(DcqError::HardStop(
                "committed_candidate_seq dropped below candidate_disposition_seq_next in runtime durability appender",
            ));
        }
        self.state.committed_candidate_seq = committed_candidate_seq;
        Ok(())
    }
}
