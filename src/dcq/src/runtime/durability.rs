use super::*;
use crate::append::CrcAppendDispatch;
use crate::ingest::RAW_CAPTURE_STAGED_PAYLOAD_HARD_STOP;
use crossbeam_channel as barrier_channel;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

mod appender;
mod barrier;
mod mapped_segment;
mod sink;

use self::appender::writeback::RuntimeWritebackWorker;
pub use self::appender::RuntimeRawPayloadPendingStage;
use self::barrier::*;
use self::mapped_segment::*;
mod async_state;
mod commit_timing;
mod completion_timing;
mod config;
mod raw_payload;
#[cfg(target_os = "linux")]
pub(crate) use self::config::{
    runtime_barrier_cpu as device_barrier_cpu,
    runtime_pin_current_thread_to_cpu as pin_device_barrier_cpu,
    runtime_pretouch_page_size_bytes as storage_page_size_bytes,
};

pub(crate) use self::async_state::SingleRawCapturePayload;
pub use self::async_state::{
    evaluate_runtime_async_durability, RuntimeAsyncDurabilityBacklog,
    RuntimeAsyncDurabilityCursors, RuntimeAsyncDurabilityDecision,
    RuntimeAsyncDurabilityHealthState, RuntimeAsyncDurabilityInput, RuntimeAsyncDurabilityPolicy,
    RuntimeAsyncDurabilityVolatileResidence, RuntimeDurabilityState, RuntimeNormalizationInput,
};
pub(crate) use self::commit_timing::runtime_commit_timing;
pub use self::commit_timing::{
    runtime_barrier_queue_reason_label, runtime_durability_timing_enabled_for_diagnostics,
    runtime_writeback_active_op_label, runtime_writeback_precondition_reason_label,
    RuntimeCommitIntentFlushReason, RUNTIME_BARRIER_QUEUE_REASON_ACTIVE_FENCE_RESIDENCE,
    RUNTIME_BARRIER_QUEUE_REASON_COMPLETION_POLL_DELAY, RUNTIME_BARRIER_QUEUE_REASON_HOST_BLACKOUT,
    RUNTIME_BARRIER_QUEUE_REASON_NONE, RUNTIME_BARRIER_QUEUE_REASON_SUBMISSION_RING_FULL,
    RUNTIME_BARRIER_QUEUE_REASON_UNKNOWN, RUNTIME_BARRIER_QUEUE_REASON_WORKER_WAKE_RUN,
    RUNTIME_BARRIER_QUEUE_REASON_WRITEBACK_NOT_READY, RUNTIME_WRITEBACK_ACTIVE_OP_CODE_MAX,
    RUNTIME_WRITEBACK_ACTIVE_OP_FENCE_IDLE_WAIT, RUNTIME_WRITEBACK_ACTIVE_OP_IDLE,
    RUNTIME_WRITEBACK_ACTIVE_OP_WAIT_AFTER, RUNTIME_WRITEBACK_ACTIVE_OP_WRITE,
    RUNTIME_WRITEBACK_PRECONDITION_REASON_CODE_MAX,
    RUNTIME_WRITEBACK_PRECONDITION_REASON_COMPLETED_LAGGING,
    RUNTIME_WRITEBACK_PRECONDITION_REASON_NONE, RUNTIME_WRITEBACK_PRECONDITION_REASON_NOT_ENQUEUED,
    RUNTIME_WRITEBACK_PRECONDITION_REASON_NOT_SUBMITTED,
    RUNTIME_WRITEBACK_PRECONDITION_REASON_READY_AT_FLUSH,
    RUNTIME_WRITEBACK_PRECONDITION_REASON_READY_PREFIX_HELD_FOR_COHORT,
    RUNTIME_WRITEBACK_PRECONDITION_REASON_WORKER_ACTIVE_LAGGING,
    RUNTIME_WRITEBACK_PRECONDITION_REASON_WORKER_IDLE_WHILE_LAGGING,
};
pub use self::completion_timing::{
    RuntimeDurabilityCommitCompletion, RuntimeDurabilityCommitTiming,
};
#[cfg(test)]
pub(crate) use self::config::runtime_commit_intent_batching;
pub(crate) use self::config::{
    runtime_barrier_cpu, runtime_barrier_queue_capacity, runtime_duration_ns, runtime_elapsed_ns,
    runtime_pin_current_thread_to_cpu, runtime_writeback_cpu,
    validate_runtime_barrier_queue_capacity,
};
#[cfg(test)]
pub(crate) use self::config::{
    runtime_barrier_deadline_budget_default_ns, runtime_barrier_deadline_budget_override_ns,
    runtime_barrier_effective_deadline_budgets, runtime_barrier_max_coalesce,
    runtime_barrier_recv_spin_default_ns, runtime_commit_intent_max_residence_ns,
    RUNTIME_BARRIER_DEADLINE_BUDGET_NS, RUNTIME_BARRIER_QUEUE_CAPACITY,
    RUNTIME_BARRIER_RECV_SPIN_NS_MAX, RUNTIME_RAW_BARRIER_DEADLINE_BUDGET_NS,
};
pub use self::config::{
    runtime_raw_barrier_effective_config_for_diagnostics,
    set_runtime_barrier_deadline_budget_override_for_diagnostics,
    set_runtime_barrier_max_coalesce_override_for_diagnostics,
    set_runtime_commit_intent_batching_override_for_diagnostics,
    set_runtime_commit_intent_max_residence_override_for_diagnostics,
    RuntimeMappedSegmentPretouchConfig, RuntimeMappedSegmentPretouchMode,
    RuntimeMappedSegmentPretouchSnapshot, RuntimeRawBarrierEffectiveConfig,
};
pub use self::raw_payload::{
    RuntimeDurabilityCommit, RuntimeDurabilityPendingCommit, RuntimeDurableBlockProof,
    RuntimeRawPayloadStage, RuntimeRawPayloadStageFillError, RuntimeRawPayloadWriter,
    RuntimeRawPayloadWriterError,
};

/// Production runtime raw-capture sink with strict no-bp/bp hot-path contracts.
#[derive(Debug, Clone)]
pub struct RuntimeRawCaptureSink {
    max_raw_record_bytes: usize,
    staged_payload: Vec<u8>,
    staged_len: usize,
    staged_present: bool,
    no_bp_observation: NoBpHotPathRuntimeObservation,
    bp_observation: BpHotPathRuntimeObservation,
}

#[derive(Debug, Clone, Copy)]
struct RuntimeOpenRawBlock {
    group_id: u64,
    record_seq_start: u64,
    write_offset: u64,
    records_region_len: usize,
    record_count: u32,
    records_region_crc32c: u32,
    used_non_temporal_store: bool,
    append_copy_crc_ns: u64,
    submit_started: RuntimeTimingStart,
}

/// Advisory snapshot for bounded completion-poll readiness.
///
/// The token is process-local telemetry only. It is not a durability cursor, it
/// does not advance committed state, and callers must not use it as replay or
/// retention authority.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeDurabilityCompletionPollToken {
    ready_commits_len: usize,
    ordered_completions_len: usize,
    completion_or_failure_may_be_observable: bool,
    commit_progress_snapshot_missed: bool,
    unobserved_commit_progress_available: bool,
    next_completion_group_id: u64,
    committed_end_bytes: u64,
    in_flight_commit_count: u64,
    pending_barrier_requests_len: usize,
    pending_barrier_front_end_bytes: u64,
    writeback_completed_end_bytes: u64,
    barrier_issue_progress: bool,
    pending_barrier_issue_poll_due: bool,
}

impl RuntimeDurabilityCompletionPollToken {
    /// Return whether this snapshot indicates an immediate bounded poll can
    /// consume completions or release local barrier-issue work.
    #[inline(always)]
    pub fn progress_available(self) -> bool {
        self.ready_commits_len != 0
            || self.ordered_completions_len != 0
            || self.completion_or_failure_may_be_observable
            || self.unobserved_commit_progress_available
            || self.barrier_issue_progress
            || self.pending_barrier_issue_poll_due
    }

    /// Return whether a bounded poll can observe completed durability work.
    ///
    /// Unlike `progress_available`, this excludes locally-held barrier issue
    /// work. Callers that service issue work separately can use this to keep
    /// completion observation under their own progress watchdog.
    #[inline(always)]
    pub fn completion_observation_available(self) -> bool {
        self.ready_commits_len != 0
            || self.ordered_completions_len != 0
            || self.completion_or_failure_may_be_observable
            || self.unobserved_commit_progress_available
            || self.commit_progress_snapshot_missed
    }

    /// Return whether this token is a safe no-progress hint for suppressing an
    /// opportunistic empty completion poll.
    ///
    /// This is advisory only. Snapshot misses are not treated as no-progress:
    /// callers must poll when the nonblocking progress snapshot was missed,
    /// because a completed barrier may be observable only through the ordered
    /// completion path.
    #[inline(always)]
    pub fn empty_poll_no_progress_observed(self) -> bool {
        !self.progress_available() && !self.commit_progress_snapshot_missed
    }

    /// Return whether two no-progress tokens guard the same empty-poll
    /// backoff window.
    ///
    /// Fields that can make a bounded poll consume completions or release a
    /// local barrier issue are excluded here because `progress_available`
    /// already rejects them. Volatile counts that can change while no poll can
    /// make progress, such as in-flight request depth, are intentionally not
    /// part of the guard. Cursor and writeback front-edge movement still break
    /// the guard so callers cannot skip after ordered durability or writeback
    /// readiness advances.
    #[inline(always)]
    pub fn empty_poll_skip_equivalent(self, other: Self) -> bool {
        self.empty_poll_no_progress_observed()
            && other.empty_poll_no_progress_observed()
            && self.next_completion_group_id == other.next_completion_group_id
            && self.committed_end_bytes == other.committed_end_bytes
            && self.pending_barrier_front_end_bytes == other.pending_barrier_front_end_bytes
            && self.writeback_completed_end_bytes == other.writeback_completed_end_bytes
    }
}

struct LocalReleaseExpiry {
    waited_for_prior: bool,
    evidence: serde_json::Value,
}

impl LocalReleaseExpiry {
    fn error(&self) -> DcqError {
        DcqError::HardStop(if self.waited_for_prior {
            "single-flight commit missed its fence-start deadline waiting for the prior group"
        } else {
            "single-flight commit missed its fence-start deadline before local release"
        })
    }
}

/// Runtime durability appender that seals blocks and publishes CommitMarker barriers.
pub struct RuntimeDurabilityAppender {
    segment_path: PathBuf,
    segment_capacity_bytes: u64,
    append_limits: AppendLimits,
    runtime_append_policy: SealRuntimePolicy,
    runtime_raw_append_policy: SealRuntimePolicy,
    runtime_crc32c_append_dispatch: CrcAppendDispatch,
    runtime_durability_timing_enabled: bool,
    barrier_backend: BarrierBackend,
    barrier_queue_capacity: usize,
    barrier_max_coalesce: usize,
    barrier_deadline_guard_ns: u64,
    commit_intent_max_residence_ns: u64,
    // One bounded cold snapshot. Never consulted to advance a cursor.
    local_release_expiry: Option<Box<LocalReleaseExpiry>>,
    commit_intent_batching: bool,
    single_flight_conveyor: bool,
    preconditioned_single_flight_conveyor: bool,
    barrier_worker: RuntimeBarrierWorker,
    writeback_worker: Option<RuntimeWritebackWorker>,
    state: RuntimeDurabilityState,
    submitted_candidate_seq: u64,
    submitted_candidate_disposition_seq_next: u64,
    submitted_replay_seq: u64,
    submitted_raw_disposition_seq_next: u64,
    next_completion_group_id: u64,
    ordered_completions: VecDeque<RuntimeBarrierCompletion>,
    ready_commits: VecDeque<RuntimeDurabilityCommitCompletion>,
    in_flight_submitted_at: VecDeque<RuntimeTimingStart>,
    pending_barrier_requests: VecDeque<RuntimeBarrierRequest>,
    last_commit_intent_submitted_at: Option<RuntimeTimingStart>,
    commit_progress: Arc<CommitProgress>,
    mapped_segment: RuntimeMappedSegment,
    open_raw_block: Option<RuntimeOpenRawBlock>,
    raw_writer_id: u64,
    raw_fill_revision: u64,
    records_region: Vec<u8>,
    block_bytes: Vec<u8>,
    replay_admission_payloads: Vec<[u8; 32]>,
    barrier_config: Box<RuntimeRawBarrierEffectiveConfig>,
}

#[cfg(test)]
mod tests;
