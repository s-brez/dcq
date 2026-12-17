/// One ordered async durability completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeDurabilityCommitCompletion {
    /// Committed group id.
    pub committed_group_id: u64,
    /// Committed byte boundary after this publication.
    pub committed_end_bytes: u64,
    /// Bytes removed from the volatile uncommitted window.
    pub committed_block_bytes: u64,
    /// Committed candidate NORMALIZED_DBN record sequence.
    pub committed_candidate_seq: u64,
    /// Committed terminalized candidate sequence.
    pub candidate_disposition_seq_next: u64,
    /// Committed replay sequence.
    pub committed_replay_seq_next: u64,
    /// Committed raw terminal sequence.
    pub raw_disposition_seq_next: u64,
    /// Diagnostic timing split for this commit group.
    pub timing: RuntimeDurabilityCommitTiming,
}

/// Diagnostic timing split for one runtime durability commit group.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeDurabilityCommitTiming {
    /// Time spent sealing/copying the append block and computing CRC32C.
    pub append_copy_crc_ns: u64,
    /// Time spent preparing CommitMarker metadata, submitting to the barrier worker,
    /// and advancing submitted cursors.
    pub marker_prepare_submit_ns: u64,
    /// Time spent queued before the barrier worker begins this request.
    pub barrier_queue_wait_ns: u64,
    /// Portion of barrier queue wait attributable to an already-running prior
    /// fence/barrier on the single barrier worker.
    pub barrier_queue_wait_prior_fence_ns: u64,
    /// Portion of barrier queue wait attributable to waking/scheduling the
    /// barrier worker after it was available.
    pub barrier_queue_wait_worker_scheduling_ns: u64,
    /// Portion of queue wait deliberately spent attaching compatible COMMIT
    /// waiters to the same durability fence. This is `0` for the production
    /// no-fixed-wait path and nonzero only for explicitly configured
    /// diagnostic coalescing.
    pub barrier_intentional_coalesce_wait_ns: u64,
    /// Portion of queue wait spent in the deadline-safe pre-fence coordinator
    /// waiting for eligible contiguous COMMIT coverage. Unlike diagnostic fixed
    /// coalescing, this wait is bounded by the earliest request deadline minus
    /// the configured guard.
    pub barrier_pre_fence_coordination_wait_ns: u64,
    /// Stable queue/residence reason code for the dominant pre-fence wait.
    pub barrier_queue_reason_code: u64,
    /// Time spent writing the CommitMarker slot.
    pub barrier_marker_write_ns: u64,
    /// Time spent issuing the writeback-start hint before the durability fence.
    pub barrier_writeback_start_ns: u64,
    /// Time spent waiting after the writeback hint before the durability fence.
    pub barrier_writeback_wait_after_ns: u64,
    /// Whether the pre-fence writeback wait-after phase ran.
    pub barrier_writeback_wait_after_invoked: u64,
    /// `0` for cumulative baseline WAIT_AFTER, `1` for incremental catch-up,
    /// `2` for proactive writeback conveyor with catch-up, `3` for conveyor
    /// fail-closed, and `4` for zero-lag sealed-data skip.
    pub barrier_writeback_wait_after_mode_code: u64,
    /// Bitmask describing which byte classes the wait-after phase covered.
    pub barrier_writeback_wait_after_reason_code: u64,
    /// Start offset of the wait-after range.
    pub barrier_writeback_wait_after_range_start_bytes: u64,
    /// Byte length of the wait-after range.
    pub barrier_writeback_wait_after_range_len_bytes: u64,
    /// SegmentHeader bytes covered by the wait-after range.
    pub barrier_writeback_wait_after_segment_header_bytes: u64,
    /// CommitMarker bytes covered by the wait-after range.
    pub barrier_writeback_wait_after_commit_marker_bytes: u64,
    /// Sealed DCS data bytes covered by the wait-after range.
    pub barrier_writeback_wait_after_sealed_data_bytes: u64,
    /// Sealed data bytes waited again despite prior barrier-lane coverage.
    pub barrier_writeback_wait_after_repeated_bytes: u64,
    /// Barrier-lane writeback cursor before catch-up.
    pub barrier_writeback_cursor_bytes: u64,
    /// Writeback submitted end for this barrier catch-up.
    pub barrier_writeback_submitted_end_bytes: u64,
    /// Completed writeback end before WAIT_AFTER.
    pub barrier_writeback_completed_end_before_wait_bytes: u64,
    /// Completed writeback end after WAIT_AFTER.
    pub barrier_writeback_completed_end_after_wait_bytes: u64,
    /// Target bytes not covered by the completed cursor before WAIT_AFTER.
    pub barrier_writeback_target_minus_completed_before_wait_bytes: u64,
    /// Start offset of the sealed-data WAIT_AFTER range.
    pub barrier_writeback_sealed_data_wait_start_bytes: u64,
    /// End offset of the sealed-data WAIT_AFTER range.
    pub barrier_writeback_sealed_data_wait_end_bytes: u64,
    /// Byte length of the sealed-data WAIT_AFTER range.
    pub barrier_writeback_sealed_data_wait_len_bytes: u64,
    /// Start offset of the CommitMarker WAIT_AFTER range.
    pub barrier_writeback_commit_marker_wait_start_bytes: u64,
    /// End offset of the CommitMarker WAIT_AFTER range.
    pub barrier_writeback_commit_marker_wait_end_bytes: u64,
    /// Byte length of the CommitMarker WAIT_AFTER range.
    pub barrier_writeback_commit_marker_wait_len_bytes: u64,
    /// Start offset of the SegmentHeader WAIT_AFTER range.
    pub barrier_writeback_segment_header_wait_start_bytes: u64,
    /// End offset of the SegmentHeader WAIT_AFTER range.
    pub barrier_writeback_segment_header_wait_end_bytes: u64,
    /// Byte length of the SegmentHeader WAIT_AFTER range.
    pub barrier_writeback_segment_header_wait_len_bytes: u64,
    /// Time spent in the writeback-visible/wait phase.
    pub barrier_writeback_wait_ns: u64,
    /// Bytes by which the commit target was ahead of writeback at barrier issue.
    pub barrier_writeback_lag_bytes_at_issue: u64,
    /// Time spent in the durability fence.
    pub barrier_durability_fence_ns: u64,
    /// Time spent publishing internal committed progress after the fence returns.
    pub barrier_progress_publish_ns: u64,
    /// Time spent publishing the barrier worker completion into the bounded
    /// completion ring after all durability/progress work finished.
    pub barrier_completion_publish_ns: u64,
    /// End-to-end barrier-worker time for the request.
    pub barrier_total_ns: u64,
    /// Request queue wait plus barrier-worker time. This is the comparable
    /// end-to-end request latency; `barrier_total_ns` intentionally excludes
    /// queue residence.
    pub barrier_end_to_end_ns: u64,
    /// Number of consecutive commit groups covered by the durability fence
    /// that made this request durable.
    pub barrier_groups_covered_by_fence: u64,
    /// Number of other COMMIT waiters attached to the same durability fence.
    pub barrier_coalesced_waiter_count: u64,
    /// Number of times the fence target was extended to include later COMMIT
    /// work while preserving the earlier durability boundary.
    pub barrier_target_extended_count: u64,
    /// Number of redundant durability fences avoided for this completed COMMIT.
    pub barrier_redundant_fence_avoided_count: u64,
    /// First group covered by the durability fence that made this request durable.
    pub barrier_target_group_start_id: u64,
    /// Last group covered by the durability fence that made this request durable.
    pub barrier_target_group_end_id: u64,
    /// Producer-observed unresolved COMMIT depth immediately after submitting
    /// this request.
    pub barrier_queue_depth_at_submit: u64,
    /// Age of the oldest unresolved COMMIT at submit time.
    pub barrier_oldest_commit_age_ns_at_submit: u64,
    /// Best-effort count of already in-flight fences at submit time.
    pub barrier_in_flight_fence_count_at_submit: u64,
    /// Monotonic deadline timestamp for this request. `0` means no explicit
    /// deadline was attached in the runtime barrier lane.
    pub barrier_deadline_ns: u64,
    /// Relative deadline budget used for slack accounting. `0` means no
    /// explicit deadline/slack was attached in this runtime lane.
    pub barrier_deadline_budget_ns: u64,
    /// Remaining slack against the configured deadline at completion. Kept as
    /// the compatibility field for older reports.
    pub barrier_deadline_slack_ns: u64,
    /// Remaining slack immediately after enqueue.
    pub barrier_deadline_slack_at_enqueue_ns: u64,
    /// Remaining slack when the barrier worker starts the request.
    pub barrier_deadline_slack_at_start_ns: u64,
    /// Remaining slack when the COMMIT completion is published.
    pub barrier_deadline_slack_at_completion_ns: u64,
    /// Time from COMMIT intent creation in the raw submit lane until the intent
    /// is released to the barrier worker.
    pub commit_intent_residence_ns: u64,
    /// Time a preconditioned single-flight COMMIT intent spent waiting for
    /// proactive writeback to cover its target before it became barrier-ready.
    /// This is upstream of the barrier worker queue and does not weaken the
    /// CommitMarker/fdatasync durability boundary.
    pub commit_intent_writeback_precondition_ns: u64,
    /// Proactive writeback runway end observed as enqueued when this intent
    /// became barrier-ready.
    pub commit_intent_writeback_enqueued_end_bytes: u64,
    /// Proactive writeback runway end observed as submitted to the kernel when
    /// this intent became barrier-ready.
    pub commit_intent_writeback_submitted_end_bytes: u64,
    /// Proactive writeback runway end observed as WAIT_AFTER-complete when this
    /// intent became barrier-ready.
    pub commit_intent_writeback_completed_end_at_flush_bytes: u64,
    /// Committed-end target this barrier-ready intent needs covered.
    pub commit_intent_next_barrier_target_bytes: u64,
    /// Configured diagnostic spin budget for waiting on proactive writeback
    /// submission lead before classifying the precondition.
    pub commit_intent_writeback_submission_spin_budget_ns: u64,
    /// Time spent in the submission-lead spin before this intent sampled the
    /// writeback runway. `0` means the production path did not actively spin.
    pub commit_intent_writeback_submission_spin_ns: u64,
    /// Number of spin-loop iterations spent waiting for writeback submission
    /// lead before sampling the runway.
    pub commit_intent_writeback_submission_spin_iterations: u64,
    /// Bytes of submission/completion runway progress observed during the spin
    /// window.
    pub commit_intent_writeback_submission_spin_progress_bytes: u64,
    /// `1` when the spin window observed any writeback runway progress.
    pub commit_intent_writeback_submission_spin_progress_observed: u64,
    /// `1` when the spin window ended with the barrier target submitted to the
    /// kernel writeback runway.
    pub commit_intent_writeback_submission_spin_target_submitted: u64,
    /// `1` when the legacy submission-lead spin would have waited, but the
    /// production path returned the immediate snapshot instead.
    pub commit_intent_writeback_submission_spin_suppressed: u64,
    /// `1` when the proactive writeback worker appeared idle while its
    /// completed runway lagged the enqueued runway.
    pub commit_intent_writeback_worker_idle_while_lagging: u64,
    /// Stable active-operation code for the writeback worker when sampled.
    pub commit_intent_writeback_active_op_code: u64,
    /// Active writeback operation range start when sampled.
    pub commit_intent_writeback_active_range_start_bytes: u64,
    /// Active writeback operation range end when sampled.
    pub commit_intent_writeback_active_range_end_bytes: u64,
    /// Time the current writeback operation had been active when sampled.
    pub commit_intent_writeback_active_op_elapsed_ns: u64,
    /// Time since writeback worker last advanced submitted/completed progress.
    pub commit_intent_writeback_last_progress_age_ns: u64,
    /// Coarse completed-runway throughput since worker spawn.
    pub commit_intent_writeback_effective_bytes_per_sec: u64,
    /// Stable reason code for the last observed writeback-precondition wait.
    pub commit_intent_writeback_precondition_reason_code: u64,
    /// Bytes by which the committed target exceeded the best relevant runway
    /// cursor when the precondition wait reason was sampled.
    pub commit_intent_writeback_precondition_lag_bytes: u64,
    /// Age of the oldest pending COMMIT intent at the flush that released this
    /// request.
    pub commit_intent_oldest_pending_age_ns_at_flush: u64,
    /// Time between this COMMIT intent and the previous intent on the same
    /// appender. `0` means first observed intent in the sequence.
    pub commit_intent_group_interarrival_ns: u64,
    /// Time spent waiting for coverage before this flush. For target-reached
    /// flushes this is the oldest pending intent age at flush time.
    pub commit_intent_coverage_wait_ns: u64,
    /// Number of pending COMMIT intents released by the flush that included this
    /// request.
    pub commit_intent_pending_count_at_flush: u64,
    /// Numeric [`crate::RuntimeCommitIntentFlushReason`] code for this request.
    pub commit_intent_flush_reason_code: u64,
    /// Intended contiguous COMMIT group coverage for this flush.
    pub commit_intent_target_groups: u64,
    /// Target groups that were unavailable when this intent was flushed.
    pub commit_intent_missing_target_groups: u64,
    /// Numeric [`crate::RuntimeCommitIntentFlushReason`] code explaining why target
    /// coverage was not safe/available. `target_reached` means target coverage
    /// was available.
    pub commit_intent_target_not_safe_reason_code: u64,
    /// Remaining deadline slack when this intent was flushed to the barrier lane.
    pub commit_intent_deadline_slack_at_flush_ns: u64,
    /// Current configured safety floor reserved for fence/writeback/start tails
    /// when deciding whether target coverage can continue waiting.
    pub commit_intent_predicted_safe_fence_floor_ns: u64,
    /// `1` when a preconditioned single-flight cadence had to release a
    /// writeback-ready prefix before the newest pending target was ready.
    pub commit_intent_ready_prefix_issued: u64,
    /// Number of later pending groups left behind when the ready prefix was
    /// released to preserve a bounded deadline/forced release.
    pub commit_intent_ready_prefix_fragmentation_groups: u64,
    /// Number of locally pending groups held by the sampled writeback
    /// precondition.
    pub commit_intent_writeback_precondition_held_groups: u64,
    /// `1` when a precondition sample found no writeback-ready prefix.
    pub commit_intent_ready_prefix_zero_observed: u64,
    /// Time spent advancing ordered completion/cursor state after barrier completion.
    pub ordered_cursor_advance_ns: u64,
    /// Time from barrier-worker completion publication to appender observation.
    pub completion_observation_lag_ns: u64,
    /// Time spent in the producer-side submit path.
    pub submit_total_ns: u64,
}
