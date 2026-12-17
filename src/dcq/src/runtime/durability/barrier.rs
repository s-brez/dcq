use super::*;

#[derive(Debug, Clone, Copy)]
pub(crate) struct RuntimeBarrierRequest {
    pub(crate) operation: PreparedBarrierOperation,
    pub(crate) submitted: RuntimeSubmittedCommit,
    pub(crate) submitted_at: RuntimeTimingStart,
    pub(crate) residence_started_at: RuntimeTimingStart,
    pub(crate) deadline_started_at: RuntimeTimingStart,
    pub(crate) deadline_budget_ns: u64,
}

impl RuntimeBarrierRequest {
    fn submission_window(&self) -> Result<crate::barrier::BarrierSubmissionWindow> {
        let submitted =
            self.residence_started_at
                .deadline_after_ns(0)
                .ok_or(DcqError::HardStop(
                    "missing monotonic barrier submission time",
                ))?;
        let deadline = if self.deadline_budget_ns == 0 {
            None
        } else {
            Some(
                self.deadline_started_at
                    .deadline_after_ns(self.deadline_budget_ns)
                    .ok_or(DcqError::HardStop(
                        "invalid monotonic barrier queue deadline",
                    ))?,
            )
        };
        Ok(crate::barrier::BarrierSubmissionWindow {
            submitted,
            deadline,
            #[cfg(target_os = "linux")]
            writes: self.submitted.writes,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuntimeSubmittedCommit {
    #[cfg(target_os = "linux")]
    pub(crate) writes: Option<crate::barrier::write_deadline::WriteWindow>,
    pub(crate) group_id: u64,
    pub(crate) committed_end_bytes: u64,
    pub(crate) committed_candidate_seq: u64,
    pub(crate) candidate_disposition_seq_next: u64,
    pub(crate) committed_replay_seq_next: u64,
    pub(crate) raw_disposition_seq_next: u64,
    pub(crate) timing: RuntimeDurabilitySubmitTiming,
}

impl RuntimeSubmittedCommit {
    pub(crate) fn committed_block_bytes(self, previous_committed_end_bytes: u64) -> u64 {
        self.committed_end_bytes
            .saturating_sub(previous_committed_end_bytes)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RuntimeDurabilitySubmitTiming {
    pub(crate) append_copy_crc_ns: u64,
    pub(crate) marker_prepare_submit_ns: u64,
    pub(crate) submit_total_ns: u64,
    pub(crate) queue_depth_at_submit: u64,
    pub(crate) oldest_commit_age_ns_at_submit: u64,
    pub(crate) in_flight_fence_count_at_submit: u64,
    pub(crate) deadline_ns: u64,
    pub(crate) deadline_budget_ns: u64,
    pub(crate) deadline_slack_at_enqueue_ns: u64,
    pub(crate) commit_intent_residence_ns: u64,
    pub(crate) commit_intent_residence_reason_code: u64,
    pub(crate) commit_intent_writeback_precondition_ns: u64,
    pub(crate) commit_intent_writeback_enqueued_end_bytes: u64,
    pub(crate) commit_intent_writeback_submitted_end_bytes: u64,
    pub(crate) commit_intent_writeback_completed_end_at_flush_bytes: u64,
    pub(crate) commit_intent_next_barrier_target_bytes: u64,
    pub(crate) commit_intent_writeback_submission_spin_budget_ns: u64,
    pub(crate) commit_intent_writeback_submission_spin_ns: u64,
    pub(crate) commit_intent_writeback_submission_spin_iterations: u64,
    pub(crate) commit_intent_writeback_submission_spin_progress_bytes: u64,
    pub(crate) commit_intent_writeback_submission_spin_progress_observed: u64,
    pub(crate) commit_intent_writeback_submission_spin_target_submitted: u64,
    pub(crate) commit_intent_writeback_submission_spin_suppressed: u64,
    pub(crate) commit_intent_writeback_worker_idle_while_lagging: u64,
    pub(crate) commit_intent_writeback_active_op_code: u64,
    pub(crate) commit_intent_writeback_active_range_start_bytes: u64,
    pub(crate) commit_intent_writeback_active_range_end_bytes: u64,
    pub(crate) commit_intent_writeback_active_op_elapsed_ns: u64,
    pub(crate) commit_intent_writeback_last_progress_age_ns: u64,
    pub(crate) commit_intent_writeback_effective_bytes_per_sec: u64,
    pub(crate) commit_intent_writeback_precondition_reason_code: u64,
    pub(crate) commit_intent_writeback_precondition_lag_bytes: u64,
    pub(crate) commit_intent_oldest_pending_age_ns_at_flush: u64,
    pub(crate) commit_intent_group_interarrival_ns: u64,
    pub(crate) commit_intent_coverage_wait_ns: u64,
    pub(crate) commit_intent_pending_count_at_flush: u64,
    pub(crate) commit_intent_flush_reason_code: u64,
    pub(crate) commit_intent_target_groups: u64,
    pub(crate) commit_intent_missing_target_groups: u64,
    pub(crate) commit_intent_target_not_safe_reason_code: u64,
    pub(crate) commit_intent_deadline_slack_at_flush_ns: u64,
    pub(crate) commit_intent_predicted_safe_fence_floor_ns: u64,
    pub(crate) commit_intent_ready_prefix_issued: u64,
    pub(crate) commit_intent_ready_prefix_fragmentation_groups: u64,
    pub(crate) commit_intent_writeback_precondition_held_groups: u64,
    pub(crate) commit_intent_ready_prefix_zero_observed: u64,
}

pub(crate) struct RuntimeCommitSubmissionInput {
    pub(crate) header: BlockHeader,
    pub(crate) footer: BlockFooter,
    pub(crate) committed_candidate_seq: u64,
    pub(crate) candidate_disposition_seq_next: u64,
    pub(crate) committed_replay_seq_next: u64,
    pub(crate) raw_disposition_seq_next: u64,
    pub(crate) append_copy_crc_ns: u64,
    pub(crate) submit_started: RuntimeTimingStart,
}

#[derive(Debug)]
pub(crate) struct RuntimeBarrierCompletion {
    pub(crate) submitted: RuntimeSubmittedCommit,
    pub(crate) result: Result<()>,
    pub(crate) timing: RuntimeDurabilityCommitTiming,
    pub(crate) completed_at: RuntimeTimingStart,
}

pub(crate) struct RuntimeBarrierWorker {
    pub(crate) request_tx: Option<barrier_channel::Sender<RuntimeBarrierRequest>>,
    // One release can be outstanding. The bounded request ring still
    // carries and charges each member separately.
    pub(in crate::runtime::durability) release_tx: Option<barrier_channel::Sender<usize>>,
    pub(crate) completion_rx: barrier_channel::Receiver<RuntimeBarrierCompletion>,
    pub(crate) join_handle: Option<thread::JoinHandle<()>>,
    pub(crate) failed: Arc<AtomicBool>,
    pub(crate) failed_reason: Arc<AtomicU8>,
    pub(crate) coalesced_pairs: Arc<AtomicU64>,
    pub(crate) phase_state: Arc<PreparedBarrierPhaseState>,
    pub(crate) deadline_budget_ns: u64,
    pub(crate) enqueue_deadline_budget_ns: u64,
}

mod api;
mod scheduler;
mod worker;

use api::runtime_barrier_queue_wait_split;
