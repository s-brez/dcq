use super::*;

/// Reason a locally batched COMMIT intent set was released to the barrier worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeCommitIntentFlushReason {
    /// Intent batching is disabled; requests go directly to the barrier worker.
    Disabled,
    /// The configured contiguous coverage target was reached.
    TargetReached,
    /// The earliest pending request reached its issue deadline.
    Deadline,
    /// Submission pressure forced pending intents to be released.
    Pressure,
    /// A synchronous wait for a specific group forced release.
    WaitForCommit,
    /// A terminal/shutdown drain forced release.
    Terminal,
    /// A route-idle flush forced release.
    Idle,
    /// A roll-critical boundary forced release.
    RollCritical,
    /// A caller explicitly requested release without a narrower reason.
    Explicit,
    /// An explicit issue-now policy released one intent because waiting for
    /// target coverage would consume deadline slack.
    OldestAgeCap,
    /// Single-flight mode issued the first target immediately because no
    /// earlier fence/request was outstanding.
    SingleFlightLeader,
    /// Single-flight mode released the pending target after the active fence
    /// completed or the target became issue-ready.
    SingleFlightReady,
    /// Capture-conservation pressure released pending raw intents.
    CaptureConservation,
    /// Raw-stage resource pressure released pending raw intents.
    RawStageResourcePressure,
    /// Strict low-rate raw latency policy released pending raw intents.
    StrictLowRate,
}

impl RuntimeCommitIntentFlushReason {
    /// Highest stable reason code emitted by [`Self::code`].
    pub const CODE_MAX: usize = 14;

    /// Stable numeric reason code used in benchmark artifacts.
    #[inline(always)]
    pub fn code(self) -> u64 {
        match self {
            Self::Disabled => 0,
            Self::TargetReached => 1,
            Self::Deadline => 2,
            Self::Pressure => 3,
            Self::WaitForCommit => 4,
            Self::Terminal => 5,
            Self::Idle => 6,
            Self::RollCritical => 7,
            Self::Explicit => 8,
            Self::OldestAgeCap => 9,
            Self::SingleFlightLeader => 10,
            Self::SingleFlightReady => 11,
            Self::CaptureConservation => 12,
            Self::RawStageResourcePressure => 13,
            Self::StrictLowRate => 14,
        }
    }

    /// Stable label used in benchmark JSON summaries.
    #[inline(always)]
    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::TargetReached => "target_reached",
            Self::Deadline => "deadline",
            Self::Pressure => "pressure",
            Self::WaitForCommit => "wait_for_commit",
            Self::Terminal => "terminal",
            Self::Idle => "idle",
            Self::RollCritical => "roll_critical",
            Self::Explicit => "explicit",
            Self::OldestAgeCap => "oldest_age_cap",
            Self::SingleFlightLeader => "single_flight_leader",
            Self::SingleFlightReady => "single_flight_ready",
            Self::CaptureConservation => "capture_conservation",
            Self::RawStageResourcePressure => "raw_stage_resource_pressure",
            Self::StrictLowRate => "strict_low_rate",
        }
    }

    /// Decode a stable numeric reason code from benchmark artifacts.
    #[inline(always)]
    pub fn from_code(code: u64) -> Self {
        match code {
            0 => Self::Disabled,
            1 => Self::TargetReached,
            2 => Self::Deadline,
            3 => Self::Pressure,
            4 => Self::WaitForCommit,
            5 => Self::Terminal,
            6 => Self::Idle,
            7 => Self::RollCritical,
            8 => Self::Explicit,
            9 => Self::OldestAgeCap,
            10 => Self::SingleFlightLeader,
            11 => Self::SingleFlightReady,
            12 => Self::CaptureConservation,
            13 => Self::RawStageResourcePressure,
            14 => Self::StrictLowRate,
            _ => Self::Explicit,
        }
    }
}

/// Barrier queue/residence reason code for runtime durability timing.
pub const RUNTIME_BARRIER_QUEUE_REASON_NONE: u64 = 0;
/// Request waited behind an already-running durability fence/barrier.
pub const RUNTIME_BARRIER_QUEUE_REASON_ACTIVE_FENCE_RESIDENCE: u64 = 1;
/// Barrier worker was available, but wake-to-run/scheduler delay dominated.
pub const RUNTIME_BARRIER_QUEUE_REASON_WORKER_WAKE_RUN: u64 = 2;
/// Single-flight intent stayed local until proactive writeback covered target.
pub const RUNTIME_BARRIER_QUEUE_REASON_WRITEBACK_NOT_READY: u64 = 3;
/// Submit path hit the bounded barrier submission ring.
pub const RUNTIME_BARRIER_QUEUE_REASON_SUBMISSION_RING_FULL: u64 = 4;
/// Completion was published but not yet observed by the raw drain/appender.
pub const RUNTIME_BARRIER_QUEUE_REASON_COMPLETION_POLL_DELAY: u64 = 5;
/// Timing exceeded local attribution buckets and should be treated as host noise.
pub const RUNTIME_BARRIER_QUEUE_REASON_HOST_BLACKOUT: u64 = 6;
/// Queue/residence reason was not classifiable from available telemetry.
pub const RUNTIME_BARRIER_QUEUE_REASON_UNKNOWN: u64 = 7;

/// Writeback precondition did not block the barrier-ready intent.
pub const RUNTIME_WRITEBACK_PRECONDITION_REASON_NONE: u64 = 0;
/// Barrier target was ahead of the sealed-range enqueue cursor.
pub const RUNTIME_WRITEBACK_PRECONDITION_REASON_NOT_ENQUEUED: u64 = 1;
/// Barrier target was enqueued but not yet submitted to kernel writeback.
pub const RUNTIME_WRITEBACK_PRECONDITION_REASON_NOT_SUBMITTED: u64 = 2;
/// Writeback worker appeared idle while completed writeback lagged the target.
pub const RUNTIME_WRITEBACK_PRECONDITION_REASON_WORKER_IDLE_WHILE_LAGGING: u64 = 3;
/// Writeback worker was active while completed writeback lagged the target.
pub const RUNTIME_WRITEBACK_PRECONDITION_REASON_WORKER_ACTIVE_LAGGING: u64 = 4;
/// Completed writeback lagged, but active/idle state did not explain it.
pub const RUNTIME_WRITEBACK_PRECONDITION_REASON_COMPLETED_LAGGING: u64 = 5;
/// A writeback-ready prefix was held to preserve bounded coalescing cadence.
pub const RUNTIME_WRITEBACK_PRECONDITION_REASON_READY_PREFIX_HELD_FOR_COHORT: u64 = 6;
/// The target was ready at flush, but no earlier lag sample was observed.
pub const RUNTIME_WRITEBACK_PRECONDITION_REASON_READY_AT_FLUSH: u64 = 7;
/// Highest stable writeback precondition reason code.
pub const RUNTIME_WRITEBACK_PRECONDITION_REASON_CODE_MAX: usize = 7;

/// No writeback worker operation was active when the runway was sampled.
pub const RUNTIME_WRITEBACK_ACTIVE_OP_IDLE: u64 = 0;
/// The writeback worker was issuing advisory WRITE for a sealed range.
pub const RUNTIME_WRITEBACK_ACTIVE_OP_WRITE: u64 = 1;
/// The writeback worker was waiting for advisory writeback completion.
pub const RUNTIME_WRITEBACK_ACTIVE_OP_WAIT_AFTER: u64 = 2;
/// The writeback worker was waiting for an in-flight durability fence to clear.
pub const RUNTIME_WRITEBACK_ACTIVE_OP_FENCE_IDLE_WAIT: u64 = 3;
/// Highest stable writeback active-operation code.
pub const RUNTIME_WRITEBACK_ACTIVE_OP_CODE_MAX: usize = 3;

/// Decode a stable writeback-precondition reason code.
#[inline(always)]
pub fn runtime_writeback_precondition_reason_label(code: u64) -> &'static str {
    match code {
        RUNTIME_WRITEBACK_PRECONDITION_REASON_NONE => "none",
        RUNTIME_WRITEBACK_PRECONDITION_REASON_NOT_ENQUEUED => "not_enqueued",
        RUNTIME_WRITEBACK_PRECONDITION_REASON_NOT_SUBMITTED => "not_submitted",
        RUNTIME_WRITEBACK_PRECONDITION_REASON_WORKER_IDLE_WHILE_LAGGING => {
            "worker_idle_while_lagging"
        }
        RUNTIME_WRITEBACK_PRECONDITION_REASON_WORKER_ACTIVE_LAGGING => "worker_active_lagging",
        RUNTIME_WRITEBACK_PRECONDITION_REASON_COMPLETED_LAGGING => "completed_lagging",
        RUNTIME_WRITEBACK_PRECONDITION_REASON_READY_PREFIX_HELD_FOR_COHORT => {
            "ready_prefix_held_for_cohort"
        }
        RUNTIME_WRITEBACK_PRECONDITION_REASON_READY_AT_FLUSH => "ready_at_flush",
        _ => "unknown",
    }
}

/// Decode a stable writeback-worker active-operation code.
#[inline(always)]
pub fn runtime_writeback_active_op_label(code: u64) -> &'static str {
    match code {
        RUNTIME_WRITEBACK_ACTIVE_OP_IDLE => "idle",
        RUNTIME_WRITEBACK_ACTIVE_OP_WRITE => "write",
        RUNTIME_WRITEBACK_ACTIVE_OP_WAIT_AFTER => "wait_after",
        RUNTIME_WRITEBACK_ACTIVE_OP_FENCE_IDLE_WAIT => "fence_idle_wait",
        _ => "unknown",
    }
}

/// Whether runtime durability phase timing is active for diagnostic runs.
///
/// This is intentionally outside the certified startup surface; certified
/// profiles still reject timing on the append hot path.
pub fn runtime_durability_timing_enabled_for_diagnostics() -> bool {
    crate::barrier::runtime_durability_timing_enabled()
}

/// Decode a stable runtime barrier queue/residence reason code.
#[inline(always)]
pub fn runtime_barrier_queue_reason_label(code: u64) -> &'static str {
    match code {
        RUNTIME_BARRIER_QUEUE_REASON_NONE => "none",
        RUNTIME_BARRIER_QUEUE_REASON_ACTIVE_FENCE_RESIDENCE => "active_fence_residence",
        RUNTIME_BARRIER_QUEUE_REASON_WORKER_WAKE_RUN => "barrier_worker_wake_run",
        RUNTIME_BARRIER_QUEUE_REASON_WRITEBACK_NOT_READY => "writeback_not_ready",
        RUNTIME_BARRIER_QUEUE_REASON_SUBMISSION_RING_FULL => "submission_ring_full",
        RUNTIME_BARRIER_QUEUE_REASON_COMPLETION_POLL_DELAY => "completion_poll_delay",
        RUNTIME_BARRIER_QUEUE_REASON_HOST_BLACKOUT => "host_blackout",
        _ => "unknown",
    }
}

#[inline(always)]
pub(crate) fn runtime_barrier_queue_reason_code(
    submit: RuntimeDurabilitySubmitTiming,
    barrier_queue_wait_ns: u64,
    barrier_queue_wait_prior_fence_ns: u64,
    barrier_queue_wait_worker_scheduling_ns: u64,
    barrier_intentional_coalesce_wait_ns: u64,
    barrier_pre_fence_coordination_wait_ns: u64,
) -> u64 {
    if submit.commit_intent_writeback_precondition_ns > 0 {
        return RUNTIME_BARRIER_QUEUE_REASON_WRITEBACK_NOT_READY;
    }
    if submit.commit_intent_residence_reason_code != RUNTIME_BARRIER_QUEUE_REASON_NONE {
        return submit.commit_intent_residence_reason_code;
    }
    if barrier_queue_wait_prior_fence_ns > 0
        && barrier_queue_wait_prior_fence_ns >= barrier_queue_wait_worker_scheduling_ns
    {
        return RUNTIME_BARRIER_QUEUE_REASON_ACTIVE_FENCE_RESIDENCE;
    }
    if barrier_queue_wait_worker_scheduling_ns > 0 {
        return RUNTIME_BARRIER_QUEUE_REASON_WORKER_WAKE_RUN;
    }
    if barrier_intentional_coalesce_wait_ns > 0 || barrier_pre_fence_coordination_wait_ns > 0 {
        return RUNTIME_BARRIER_QUEUE_REASON_ACTIVE_FENCE_RESIDENCE;
    }
    if barrier_queue_wait_ns > 0 {
        return RUNTIME_BARRIER_QUEUE_REASON_UNKNOWN;
    }
    RUNTIME_BARRIER_QUEUE_REASON_NONE
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn runtime_commit_timing(
    submit: RuntimeDurabilitySubmitTiming,
    barrier_queue_wait_ns: u64,
    barrier_queue_wait_prior_fence_ns: u64,
    barrier_queue_wait_worker_scheduling_ns: u64,
    barrier_intentional_coalesce_wait_ns: u64,
    barrier_pre_fence_coordination_wait_ns: u64,
    deadline_slack_at_start_ns: u64,
    deadline_slack_at_completion_ns: u64,
    barrier: PreparedBarrierTiming,
    ordered_cursor_advance_ns: u64,
) -> RuntimeDurabilityCommitTiming {
    RuntimeDurabilityCommitTiming {
        append_copy_crc_ns: submit.append_copy_crc_ns,
        marker_prepare_submit_ns: submit.marker_prepare_submit_ns,
        barrier_queue_wait_ns,
        barrier_queue_wait_prior_fence_ns,
        barrier_queue_wait_worker_scheduling_ns,
        barrier_intentional_coalesce_wait_ns,
        barrier_pre_fence_coordination_wait_ns,
        barrier_queue_reason_code: runtime_barrier_queue_reason_code(
            submit,
            barrier_queue_wait_ns,
            barrier_queue_wait_prior_fence_ns,
            barrier_queue_wait_worker_scheduling_ns,
            barrier_intentional_coalesce_wait_ns,
            barrier_pre_fence_coordination_wait_ns,
        ),
        barrier_marker_write_ns: barrier.marker_write_ns,
        barrier_writeback_start_ns: barrier.writeback_start_ns,
        barrier_writeback_wait_after_ns: barrier.writeback_wait_after_ns,
        barrier_writeback_wait_after_invoked: barrier.writeback_wait_after_invoked,
        barrier_writeback_wait_after_mode_code: barrier.writeback_wait_after_mode_code,
        barrier_writeback_wait_after_reason_code: barrier.writeback_wait_after_reason_code,
        barrier_writeback_wait_after_range_start_bytes: barrier
            .writeback_wait_after_range_start_bytes,
        barrier_writeback_wait_after_range_len_bytes: barrier.writeback_wait_after_range_len_bytes,
        barrier_writeback_wait_after_segment_header_bytes: barrier
            .writeback_wait_after_segment_header_bytes,
        barrier_writeback_wait_after_commit_marker_bytes: barrier
            .writeback_wait_after_commit_marker_bytes,
        barrier_writeback_wait_after_sealed_data_bytes: barrier
            .writeback_wait_after_sealed_data_bytes,
        barrier_writeback_wait_after_repeated_bytes: barrier.writeback_wait_after_repeated_bytes,
        barrier_writeback_cursor_bytes: barrier.writeback_cursor_bytes,
        barrier_writeback_submitted_end_bytes: barrier.writeback_submitted_end_bytes,
        barrier_writeback_completed_end_before_wait_bytes: barrier
            .writeback_completed_end_before_wait_bytes,
        barrier_writeback_completed_end_after_wait_bytes: barrier
            .writeback_completed_end_after_wait_bytes,
        barrier_writeback_target_minus_completed_before_wait_bytes: barrier
            .writeback_target_minus_completed_before_wait_bytes,
        barrier_writeback_sealed_data_wait_start_bytes: barrier
            .writeback_sealed_data_wait_start_bytes,
        barrier_writeback_sealed_data_wait_end_bytes: barrier.writeback_sealed_data_wait_end_bytes,
        barrier_writeback_sealed_data_wait_len_bytes: barrier.writeback_sealed_data_wait_len_bytes,
        barrier_writeback_commit_marker_wait_start_bytes: barrier
            .writeback_commit_marker_wait_start_bytes,
        barrier_writeback_commit_marker_wait_end_bytes: barrier
            .writeback_commit_marker_wait_end_bytes,
        barrier_writeback_commit_marker_wait_len_bytes: barrier
            .writeback_commit_marker_wait_len_bytes,
        barrier_writeback_segment_header_wait_start_bytes: barrier
            .writeback_segment_header_wait_start_bytes,
        barrier_writeback_segment_header_wait_end_bytes: barrier
            .writeback_segment_header_wait_end_bytes,
        barrier_writeback_segment_header_wait_len_bytes: barrier
            .writeback_segment_header_wait_len_bytes,
        barrier_writeback_wait_ns: barrier.writeback_wait_ns,
        barrier_writeback_lag_bytes_at_issue: barrier.writeback_lag_bytes_at_issue,
        barrier_durability_fence_ns: barrier.durability_fence_ns,
        barrier_progress_publish_ns: barrier.progress_publish_ns,
        barrier_completion_publish_ns: 0,
        barrier_total_ns: barrier.total_ns,
        barrier_end_to_end_ns: barrier_queue_wait_ns.saturating_add(barrier.total_ns),
        barrier_groups_covered_by_fence: barrier.groups_covered_by_fence,
        barrier_coalesced_waiter_count: barrier.coalesced_waiter_count,
        barrier_target_extended_count: barrier.target_extended_count,
        barrier_redundant_fence_avoided_count: barrier.redundant_fence_avoided_count,
        barrier_target_group_start_id: barrier.target_group_start_id,
        barrier_target_group_end_id: barrier.target_group_end_id,
        barrier_queue_depth_at_submit: submit.queue_depth_at_submit,
        barrier_oldest_commit_age_ns_at_submit: submit.oldest_commit_age_ns_at_submit,
        barrier_in_flight_fence_count_at_submit: submit.in_flight_fence_count_at_submit,
        barrier_deadline_ns: submit.deadline_ns,
        barrier_deadline_budget_ns: submit.deadline_budget_ns,
        barrier_deadline_slack_ns: deadline_slack_at_completion_ns,
        barrier_deadline_slack_at_enqueue_ns: submit.deadline_slack_at_enqueue_ns,
        barrier_deadline_slack_at_start_ns: deadline_slack_at_start_ns,
        barrier_deadline_slack_at_completion_ns: deadline_slack_at_completion_ns,
        commit_intent_residence_ns: submit.commit_intent_residence_ns,
        commit_intent_writeback_precondition_ns: submit.commit_intent_writeback_precondition_ns,
        commit_intent_writeback_enqueued_end_bytes: submit
            .commit_intent_writeback_enqueued_end_bytes,
        commit_intent_writeback_submitted_end_bytes: submit
            .commit_intent_writeback_submitted_end_bytes,
        commit_intent_writeback_completed_end_at_flush_bytes: submit
            .commit_intent_writeback_completed_end_at_flush_bytes,
        commit_intent_next_barrier_target_bytes: submit.commit_intent_next_barrier_target_bytes,
        commit_intent_writeback_submission_spin_budget_ns: submit
            .commit_intent_writeback_submission_spin_budget_ns,
        commit_intent_writeback_submission_spin_ns: submit
            .commit_intent_writeback_submission_spin_ns,
        commit_intent_writeback_submission_spin_iterations: submit
            .commit_intent_writeback_submission_spin_iterations,
        commit_intent_writeback_submission_spin_progress_bytes: submit
            .commit_intent_writeback_submission_spin_progress_bytes,
        commit_intent_writeback_submission_spin_progress_observed: submit
            .commit_intent_writeback_submission_spin_progress_observed,
        commit_intent_writeback_submission_spin_target_submitted: submit
            .commit_intent_writeback_submission_spin_target_submitted,
        commit_intent_writeback_submission_spin_suppressed: submit
            .commit_intent_writeback_submission_spin_suppressed,
        commit_intent_writeback_worker_idle_while_lagging: submit
            .commit_intent_writeback_worker_idle_while_lagging,
        commit_intent_writeback_active_op_code: submit.commit_intent_writeback_active_op_code,
        commit_intent_writeback_active_range_start_bytes: submit
            .commit_intent_writeback_active_range_start_bytes,
        commit_intent_writeback_active_range_end_bytes: submit
            .commit_intent_writeback_active_range_end_bytes,
        commit_intent_writeback_active_op_elapsed_ns: submit
            .commit_intent_writeback_active_op_elapsed_ns,
        commit_intent_writeback_last_progress_age_ns: submit
            .commit_intent_writeback_last_progress_age_ns,
        commit_intent_writeback_effective_bytes_per_sec: submit
            .commit_intent_writeback_effective_bytes_per_sec,
        commit_intent_writeback_precondition_reason_code: submit
            .commit_intent_writeback_precondition_reason_code,
        commit_intent_writeback_precondition_lag_bytes: submit
            .commit_intent_writeback_precondition_lag_bytes,
        commit_intent_oldest_pending_age_ns_at_flush: submit
            .commit_intent_oldest_pending_age_ns_at_flush,
        commit_intent_group_interarrival_ns: submit.commit_intent_group_interarrival_ns,
        commit_intent_coverage_wait_ns: submit.commit_intent_coverage_wait_ns,
        commit_intent_pending_count_at_flush: submit.commit_intent_pending_count_at_flush,
        commit_intent_flush_reason_code: submit.commit_intent_flush_reason_code,
        commit_intent_target_groups: submit.commit_intent_target_groups,
        commit_intent_missing_target_groups: submit.commit_intent_missing_target_groups,
        commit_intent_target_not_safe_reason_code: submit.commit_intent_target_not_safe_reason_code,
        commit_intent_deadline_slack_at_flush_ns: submit.commit_intent_deadline_slack_at_flush_ns,
        commit_intent_predicted_safe_fence_floor_ns: submit
            .commit_intent_predicted_safe_fence_floor_ns,
        commit_intent_ready_prefix_issued: submit.commit_intent_ready_prefix_issued,
        commit_intent_ready_prefix_fragmentation_groups: submit
            .commit_intent_ready_prefix_fragmentation_groups,
        commit_intent_writeback_precondition_held_groups: submit
            .commit_intent_writeback_precondition_held_groups,
        commit_intent_ready_prefix_zero_observed: submit.commit_intent_ready_prefix_zero_observed,
        ordered_cursor_advance_ns,
        completion_observation_lag_ns: 0,
        submit_total_ns: submit.submit_total_ns,
    }
}
