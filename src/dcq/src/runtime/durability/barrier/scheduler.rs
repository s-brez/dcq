use super::*;

impl RuntimeBarrierWorker {
    pub(in crate::runtime::durability) const FAILED_REASON_NONE: u8 = 0;
    const FAILED_REASON_COMMIT_INTENT_DEADLINE_MISS_BEFORE_WORKER_START: u8 = 1;
    const FAILED_REASON_PRIOR_FENCE_BACKLOG_DEADLINE: u8 = 2;
    const FAILED_REASON_WORKER_WAKE_TO_RUN_BUDGET_EXCEEDED: u8 = 3;
    const FAILED_REASON_DEADLINE_TIMING_UNAVAILABLE: u8 = 4;

    #[inline(always)]
    pub(super) fn failure_error(reason_code: u8) -> DcqError {
        match reason_code {
            Self::FAILED_REASON_COMMIT_INTENT_DEADLINE_MISS_BEFORE_WORKER_START => {
                DcqError::HardStop(
                    "runtime barrier deadline missed before fence start: commit_intent_deadline_miss_before_worker_start",
                )
            }
            Self::FAILED_REASON_PRIOR_FENCE_BACKLOG_DEADLINE => DcqError::HardStop(
                "runtime barrier deadline missed before fence start: prior_fence_backlog_deadline",
            ),
            Self::FAILED_REASON_WORKER_WAKE_TO_RUN_BUDGET_EXCEEDED => DcqError::HardStop(
                "RAW_BARRIER_WORKER_WAKE_RUN_OVER_BUDGET: runtime barrier deadline missed before fence start: worker_wake_to_run_budget_exceeded",
            ),
            Self::FAILED_REASON_DEADLINE_TIMING_UNAVAILABLE => DcqError::HardStop(
                "runtime barrier deadline missed before fence start: timing_unavailable",
            ),
            _ => DcqError::HardStop("runtime barrier worker failed"),
        }
    }

    #[inline(always)]
    pub(super) fn mark_failed(failed: &AtomicBool, failed_reason: &AtomicU8, reason_code: u8) {
        if reason_code != Self::FAILED_REASON_NONE {
            failed_reason.store(reason_code, Ordering::Release);
        }
        failed.store(true, Ordering::Release);
    }

    #[inline(always)]
    pub(crate) fn request_is_covered_by_progress(
        request: &RuntimeBarrierRequest,
        commit_progress: &CommitProgress,
    ) -> bool {
        let (committed_group_id, committed_end_bytes) = commit_progress.snapshot_acquire();
        committed_group_id >= request.operation.committed_group_id
            && committed_end_bytes >= request.operation.committed_end_bytes
    }

    #[inline(always)]
    pub(super) fn deadline_slack_ns(
        request: &RuntimeBarrierRequest,
        observed_at: RuntimeTimingStart,
    ) -> u64 {
        if request.deadline_budget_ns == 0 {
            return 0;
        }
        request
            .deadline_started_at
            .deadline_after_ns(request.deadline_budget_ns)
            .map(|deadline| {
                deadline
                    .saturating_duration_since(observed_at.instant_or_now())
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64
            })
            .unwrap_or(0)
    }

    #[inline(always)]
    pub(super) fn commit_intent_pre_worker_ns(request: &RuntimeBarrierRequest) -> u64 {
        request
            .submitted
            .timing
            .commit_intent_writeback_precondition_ns
            .saturating_add(request.submitted.timing.commit_intent_residence_ns)
    }

    #[inline(always)]
    pub(super) fn timing_for_request(
        request: &RuntimeBarrierRequest,
        worker_started: RuntimeTimingStart,
        worker_completed: RuntimeTimingStart,
        worker_available_at: RuntimeTimingStart,
        intentional_coalesce_wait_ns: u64,
        pre_fence_coordination_wait_ns: u64,
        barrier_timing: PreparedBarrierTiming,
    ) -> RuntimeDurabilityCommitTiming {
        let (queue_wait_ns, queue_wait_prior_fence_ns, mut queue_wait_worker_scheduling_ns) =
            runtime_barrier_queue_wait_split(
                request.submitted_at,
                worker_started,
                worker_available_at,
            );
        queue_wait_worker_scheduling_ns =
            queue_wait_worker_scheduling_ns.saturating_sub(intentional_coalesce_wait_ns);
        queue_wait_worker_scheduling_ns =
            queue_wait_worker_scheduling_ns.saturating_sub(pre_fence_coordination_wait_ns);
        runtime_commit_timing(
            request.submitted.timing,
            queue_wait_ns,
            queue_wait_prior_fence_ns,
            queue_wait_worker_scheduling_ns,
            intentional_coalesce_wait_ns,
            pre_fence_coordination_wait_ns,
            Self::deadline_slack_ns(request, worker_started),
            Self::deadline_slack_ns(request, worker_completed),
            barrier_timing,
            0,
        )
    }

    #[inline(always)]
    pub(super) fn covered_request_timing() -> PreparedBarrierTiming {
        PreparedBarrierTiming {
            redundant_fence_avoided_count: 1,
            ..PreparedBarrierTiming::default()
        }
    }

    #[inline(always)]
    pub(super) fn coalesce_deadline_for_request(
        request: &RuntimeBarrierRequest,
        coalesce_wait_ns: u64,
    ) -> Option<std::time::Instant> {
        if coalesce_wait_ns == 0 {
            return None;
        }
        let wait_ns = if request.deadline_budget_ns == 0 {
            coalesce_wait_ns
        } else {
            coalesce_wait_ns.min(Self::deadline_slack_ns(
                request,
                RuntimeTimingStart::capture(),
            ))
        };
        (wait_ns > 0).then(|| std::time::Instant::now() + Duration::from_nanos(wait_ns))
    }

    #[inline(always)]
    pub(super) fn compare_commit_requests(
        lhs: &RuntimeBarrierRequest,
        rhs: &RuntimeBarrierRequest,
    ) -> std::cmp::Ordering {
        lhs.submitted
            .group_id
            .cmp(&rhs.submitted.group_id)
            .then_with(|| {
                lhs.operation
                    .committed_end_bytes
                    .cmp(&rhs.operation.committed_end_bytes)
            })
    }

    pub(super) fn drain_available_requests(
        request_rx: &barrier_channel::Receiver<RuntimeBarrierRequest>,
        pending: &mut Vec<RuntimeBarrierRequest>,
        max_coalesce: usize,
    ) {
        while pending.len() < max_coalesce {
            match request_rx.try_recv() {
                Ok(next) => pending.push(next),
                Err(barrier_channel::TryRecvError::Empty) => break,
                Err(barrier_channel::TryRecvError::Disconnected) => break,
            }
        }
    }

    pub(super) fn wait_for_diagnostic_coalesce_window(
        request_rx: &barrier_channel::Receiver<RuntimeBarrierRequest>,
        pending: &mut Vec<RuntimeBarrierRequest>,
        max_coalesce: usize,
        coalesce_wait_ns: u64,
    ) -> u64 {
        let Some(first) = pending.first() else {
            return 0;
        };
        let Some(deadline) = Self::coalesce_deadline_for_request(first, coalesce_wait_ns) else {
            return 0;
        };
        let first_submitted_at = first.submitted_at;
        while pending.len() < max_coalesce {
            let now = std::time::Instant::now();
            if now >= deadline {
                break;
            }
            match request_rx.recv_timeout(deadline.saturating_duration_since(now)) {
                Ok(next) => pending.push(next),
                Err(barrier_channel::RecvTimeoutError::Timeout) => break,
                Err(barrier_channel::RecvTimeoutError::Disconnected) => break,
            }
        }
        first_submitted_at
            .duration_until_ns(RuntimeTimingStart::capture())
            .min(coalesce_wait_ns)
    }

    pub(super) fn earliest_pre_fence_deadline(
        pending: &[RuntimeBarrierRequest],
        deadline_guard_ns: u64,
    ) -> Option<std::time::Instant> {
        let observed_at = RuntimeTimingStart::capture();
        let mut min_wait_ns = u64::MAX;
        for request in pending {
            if request.deadline_budget_ns == 0 {
                return None;
            }
            let slack_ns = Self::deadline_slack_ns(request, observed_at);
            if slack_ns <= deadline_guard_ns {
                return None;
            }
            min_wait_ns = min_wait_ns.min(slack_ns.saturating_sub(deadline_guard_ns));
        }
        (min_wait_ns != u64::MAX)
            .then(|| std::time::Instant::now() + Duration::from_nanos(min_wait_ns))
    }

    pub(super) fn wait_for_deadline_safe_pre_fence_window(
        request_rx: &barrier_channel::Receiver<RuntimeBarrierRequest>,
        pending: &mut Vec<RuntimeBarrierRequest>,
        max_coalesce: usize,
        deadline_guard_ns: u64,
        prefence_max_wait_ns: u64,
    ) -> u64 {
        if prefence_max_wait_ns == 0 || pending.len() >= max_coalesce || pending.is_empty() {
            return 0;
        }
        pending.sort_by(Self::compare_commit_requests);
        if Self::coalescible_prefix_len(pending, max_coalesce, RuntimeTimingStart::capture())
            >= max_coalesce
        {
            return 0;
        }
        if Self::earliest_pre_fence_deadline(pending, deadline_guard_ns).is_none() {
            return 0;
        }
        let wait_started = RuntimeTimingStart::capture();
        let coordination_deadline =
            std::time::Instant::now() + Duration::from_nanos(prefence_max_wait_ns);
        loop {
            pending.sort_by(Self::compare_commit_requests);
            if Self::coalescible_prefix_len(pending, max_coalesce, RuntimeTimingStart::capture())
                >= max_coalesce
            {
                break;
            }
            let Some(deadline) = Self::earliest_pre_fence_deadline(pending, deadline_guard_ns)
            else {
                break;
            };
            let deadline = if deadline < coordination_deadline {
                deadline
            } else {
                coordination_deadline
            };
            let now = std::time::Instant::now();
            if now >= deadline {
                break;
            }
            match request_rx.recv_timeout(deadline.saturating_duration_since(now)) {
                Ok(next) => pending.push(next),
                Err(barrier_channel::RecvTimeoutError::Timeout) => break,
                Err(barrier_channel::RecvTimeoutError::Disconnected) => break,
            }
            if pending.len() >= max_coalesce {
                pending.sort_by(Self::compare_commit_requests);
                if Self::coalescible_prefix_len(
                    pending,
                    max_coalesce,
                    RuntimeTimingStart::capture(),
                ) >= max_coalesce
                {
                    break;
                }
            }
        }
        wait_started.duration_until_ns(RuntimeTimingStart::capture())
    }

    #[inline(always)]
    pub(super) fn deadline_safe_to_extend(
        leader: &RuntimeBarrierRequest,
        candidate: &RuntimeBarrierRequest,
        observed_at: RuntimeTimingStart,
    ) -> bool {
        if leader.deadline_budget_ns == 0 && candidate.deadline_budget_ns == 0 {
            return true;
        }
        Self::deadline_slack_ns(leader, observed_at) > 0
            && Self::deadline_slack_ns(candidate, observed_at) > 0
    }

    pub(crate) fn coalescible_prefix_len(
        pending: &[RuntimeBarrierRequest],
        max_coalesce: usize,
        observed_at: RuntimeTimingStart,
    ) -> usize {
        let Some(first) = pending.first() else {
            return 0;
        };
        let mut prefix_len = 1usize;
        let mut previous_group_id = first.operation.committed_group_id;
        let mut previous_end_bytes = first.operation.committed_end_bytes;
        for candidate in pending.iter().take(max_coalesce).skip(1) {
            if candidate.operation.backend != first.operation.backend {
                break;
            }
            if candidate.operation.committed_group_id != previous_group_id.saturating_add(1) {
                break;
            }
            if candidate.operation.committed_end_bytes < previous_end_bytes {
                break;
            }
            if !Self::deadline_safe_to_extend(first, candidate, observed_at) {
                break;
            }
            prefix_len += 1;
            previous_group_id = candidate.operation.committed_group_id;
            previous_end_bytes = candidate.operation.committed_end_bytes;
        }
        prefix_len
    }

    pub(crate) fn complete_requests_covered_by_progress(
        pending: &mut Vec<RuntimeBarrierRequest>,
        completion_tx: &barrier_channel::Sender<RuntimeBarrierCompletion>,
        commit_progress: &CommitProgress,
        worker_available_at: RuntimeTimingStart,
    ) -> bool {
        let mut index = 0usize;
        while index < pending.len() {
            if !Self::request_is_covered_by_progress(&pending[index], commit_progress) {
                index += 1;
                continue;
            }
            let request = pending.remove(index);
            let worker_started = RuntimeTimingStart::capture();
            let worker_completed = RuntimeTimingStart::capture();
            let timing = Self::timing_for_request(
                &request,
                worker_started,
                worker_completed,
                worker_available_at,
                0,
                0,
                Self::covered_request_timing(),
            );
            if !Self::send_completion(
                completion_tx,
                RuntimeBarrierCompletion {
                    submitted: request.submitted,
                    result: Ok(()),
                    timing,
                    completed_at: RuntimeTimingStart::capture(),
                },
            ) {
                return false;
            }
        }
        true
    }

    #[inline(always)]
    pub(super) fn deadline_missed_at_start(
        request: &RuntimeBarrierRequest,
        worker_started: RuntimeTimingStart,
    ) -> bool {
        request.deadline_budget_ns > 0
            && request
                .deadline_started_at
                .deadline_after_ns(request.deadline_budget_ns)
                .is_none_or(|deadline| worker_started.instant_or_now() > deadline)
    }

    pub(super) fn send_deadline_miss_completions(
        batch: &[RuntimeBarrierRequest],
        completion_tx: &barrier_channel::Sender<RuntimeBarrierCompletion>,
        worker_started: RuntimeTimingStart,
        worker_available_at: RuntimeTimingStart,
        intentional_coalesce_wait_ns: u64,
        pre_fence_coordination_wait_ns: u64,
        reason_code: u8,
    ) -> bool {
        let worker_completed = RuntimeTimingStart::capture();
        for request in batch {
            let timing = Self::timing_for_request(
                request,
                worker_started,
                worker_completed,
                worker_available_at,
                intentional_coalesce_wait_ns,
                pre_fence_coordination_wait_ns,
                PreparedBarrierTiming::default(),
            );
            if !Self::send_completion(
                completion_tx,
                RuntimeBarrierCompletion {
                    submitted: request.submitted,
                    result: Err(Self::failure_error(reason_code)),
                    timing,
                    completed_at: RuntimeTimingStart::capture(),
                },
            ) {
                return false;
            }
        }
        true
    }

    pub(super) fn deadline_miss_reason_code(
        request: &RuntimeBarrierRequest,
        worker_started: RuntimeTimingStart,
        worker_available_at: RuntimeTimingStart,
        intentional_coalesce_wait_ns: u64,
        pre_fence_coordination_wait_ns: u64,
    ) -> u8 {
        let (_, prior_fence_ns, mut worker_scheduling_ns) = runtime_barrier_queue_wait_split(
            request.submitted_at,
            worker_started,
            worker_available_at,
        );
        worker_scheduling_ns = worker_scheduling_ns.saturating_sub(intentional_coalesce_wait_ns);
        worker_scheduling_ns = worker_scheduling_ns.saturating_sub(pre_fence_coordination_wait_ns);
        if Self::commit_intent_pre_worker_ns(request) >= request.deadline_budget_ns {
            return Self::FAILED_REASON_COMMIT_INTENT_DEADLINE_MISS_BEFORE_WORKER_START;
        }
        // Enforcement uses the mandatory write clock. A disabled queue
        // clock provides no evidence of either residence or CPU delay.
        if !request.submitted_at.is_enabled()
            || !worker_started.is_enabled()
            || !worker_available_at.is_enabled()
        {
            return Self::FAILED_REASON_DEADLINE_TIMING_UNAVAILABLE;
        }
        if prior_fence_ns > 0
            && (prior_fence_ns >= request.deadline_budget_ns
                || prior_fence_ns >= worker_scheduling_ns)
        {
            return Self::FAILED_REASON_PRIOR_FENCE_BACKLOG_DEADLINE;
        }
        if worker_scheduling_ns > 0 {
            return Self::FAILED_REASON_WORKER_WAKE_TO_RUN_BUDGET_EXCEEDED;
        }
        Self::FAILED_REASON_DEADLINE_TIMING_UNAVAILABLE
    }

    pub(super) fn deadline_miss_reason_code_for_batch(
        batch: &[RuntimeBarrierRequest],
        worker_started: RuntimeTimingStart,
        worker_available_at: RuntimeTimingStart,
        intentional_coalesce_wait_ns: u64,
        pre_fence_coordination_wait_ns: u64,
    ) -> u8 {
        let mut fallback = Self::FAILED_REASON_DEADLINE_TIMING_UNAVAILABLE;
        for request in batch {
            if !Self::deadline_missed_at_start(request, worker_started) {
                continue;
            }
            match Self::deadline_miss_reason_code(
                request,
                worker_started,
                worker_available_at,
                intentional_coalesce_wait_ns,
                pre_fence_coordination_wait_ns,
            ) {
                Self::FAILED_REASON_PRIOR_FENCE_BACKLOG_DEADLINE => {
                    return Self::FAILED_REASON_PRIOR_FENCE_BACKLOG_DEADLINE;
                }
                Self::FAILED_REASON_WORKER_WAKE_TO_RUN_BUDGET_EXCEEDED => {
                    fallback = Self::FAILED_REASON_WORKER_WAKE_TO_RUN_BUDGET_EXCEEDED;
                }
                reason => fallback = reason,
            }
        }
        fallback
    }

    pub(crate) fn apply_request(
        segment_file: &mut PreparedBarrierSegmentFile,
        request: &RuntimeBarrierRequest,
        commit_progress: &CommitProgress,
        phase_state: &Arc<PreparedBarrierPhaseState>,
    ) -> Result<PreparedBarrierTiming> {
        let window = Some(request.submission_window()?);
        segment_file.apply_with_marker_checkpoint_snapshot_timed_with_phase(
            &request.operation,
            commit_progress,
            Some(phase_state),
            window,
        )
    }

    pub(crate) fn send_completion(
        completion_tx: &barrier_channel::Sender<RuntimeBarrierCompletion>,
        mut completion: RuntimeBarrierCompletion,
    ) -> bool {
        let publish_started = RuntimeTimingStart::capture();
        completion.timing.barrier_completion_publish_ns =
            runtime_duration_ns(completion.completed_at, publish_started);
        completion.completed_at = publish_started;
        completion_tx.try_send(completion).is_ok()
    }
}
