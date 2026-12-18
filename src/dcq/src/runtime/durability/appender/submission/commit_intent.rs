use super::*;

impl RuntimeDurabilityAppender {
    pub(in crate::runtime::durability::appender) fn submit_commit_intent(
        &mut self,
        operation: PreparedBarrierOperation,
        mut submitted: RuntimeSubmittedCommit,
    ) -> Result<()> {
        let mut request = self
            .barrier_worker
            .prepare_request(operation, &mut submitted)?;
        self.note_commit_intent_interarrival(&mut request);
        if self.single_flight_conveyor {
            return self.submit_single_flight_commit_intent(request);
        }
        if !self.commit_intent_batching {
            self.mark_commit_intent_flush_timing(
                &mut request,
                1,
                1,
                0,
                RuntimeCommitIntentFlushReason::Disabled,
            );
            let submitted_at = request.submitted_at;
            self.ensure_in_flight_submitted_at_spare()?;
            self.barrier_worker.submit_request(request)?;
            self.in_flight_submitted_at.push_back(submitted_at);
            return Ok(());
        }
        self.flush_pending_commit_intents_if_deadline_due()?;
        self.flush_pending_commit_intents_if_age_cap_due()?;
        self.flush_pending_commit_intents_if_enqueue_full()?;
        self.push_pending_barrier_request(request)?;
        if self.pending_barrier_requests.len() >= self.barrier_max_coalesce.max(1) {
            self.try_flush_pending_commit_intents_for_reason(
                RuntimeCommitIntentFlushReason::TargetReached,
            )?;
        } else {
            self.flush_pending_commit_intents_if_deadline_due()?;
            self.flush_pending_commit_intents_if_age_cap_due()?;
        }
        Ok(())
    }

    fn submit_single_flight_commit_intent(&mut self, request: RuntimeBarrierRequest) -> Result<()> {
        self.flush_pending_commit_intents_if_deadline_due()?;
        self.flush_pending_commit_intents_if_age_cap_due()?;
        self.flush_pending_commit_intents_if_enqueue_full()?;
        self.push_pending_barrier_request(request)?;
        let flush_len = self.single_flight_flush_len_for_reason(
            RuntimeCommitIntentFlushReason::SingleFlightLeader,
        )?;
        if flush_len > 0 {
            let flush_reason = self.single_flight_release_reason(
                RuntimeCommitIntentFlushReason::SingleFlightLeader,
                flush_len,
            );
            self.flush_pending_commit_intents_for_reason_limited(flush_reason, flush_len)?;
        } else {
            self.flush_pending_commit_intents_if_deadline_due()?;
            self.flush_pending_commit_intents_if_age_cap_due()?;
        }
        Ok(())
    }

    pub(in crate::runtime::durability::appender) fn flush_pending_commit_intents_if_enqueue_full(
        &mut self,
    ) -> Result<()> {
        if self.pending_barrier_requests.len() < self.pending_barrier_requests.capacity() {
            return Ok(());
        }
        if self.single_flight_conveyor {
            self.flush_single_flight_pending_if_issue_ready(
                RuntimeCommitIntentFlushReason::Pressure,
            )?;
        } else {
            self.try_flush_pending_commit_intents_for_reason(
                RuntimeCommitIntentFlushReason::TargetReached,
            )?;
        }
        Ok(())
    }

    fn note_commit_intent_interarrival(&mut self, request: &mut RuntimeBarrierRequest) {
        request.submitted.timing.commit_intent_group_interarrival_ns = self
            .last_commit_intent_submitted_at
            .replace(request.submitted_at)
            .map(|last| runtime_duration_ns(last, request.submitted_at))
            .unwrap_or(0);
    }

    fn mark_commit_intent_flush_timing(
        &self,
        request: &mut RuntimeBarrierRequest,
        pending_count_at_flush: u64,
        pending_total_at_flush: u64,
        oldest_pending_age_ns_at_flush: u64,
        reason: RuntimeCommitIntentFlushReason,
    ) {
        let target_groups = self.barrier_max_coalesce.max(1) as u64;
        let missing_target_groups = target_groups.saturating_sub(pending_count_at_flush);
        let target_not_safe_reason_code = if missing_target_groups == 0 {
            RuntimeCommitIntentFlushReason::TargetReached.code()
        } else {
            reason.code()
        };
        let deadline_slack_at_flush_ns = if request.deadline_budget_ns == 0 {
            0
        } else {
            request
                .deadline_budget_ns
                .saturating_sub(runtime_elapsed_ns(request.deadline_started_at))
        };
        let preconditioned_single_flight =
            self.preconditioned_single_flight_conveyor && self.single_flight_conveyor;
        request
            .submitted
            .timing
            .commit_intent_next_barrier_target_bytes = request.operation.committed_end_bytes;
        let writeback_runway =
            (preconditioned_single_flight || self.runtime_durability_timing_enabled).then(|| {
                self.snapshot_writeback_runway_for_precondition_target(
                    request.operation.committed_end_bytes,
                    preconditioned_single_flight,
                )
            });
        if request
            .submitted
            .timing
            .commit_intent_writeback_precondition_reason_code
            == RUNTIME_WRITEBACK_PRECONDITION_REASON_NONE
        {
            if let Some(writeback_runway) = writeback_runway {
                Self::record_writeback_runway_snapshot(
                    &mut request.submitted.timing,
                    writeback_runway,
                    request.operation.committed_end_bytes,
                );
            }
        }
        if request
            .submitted
            .timing
            .commit_intent_writeback_precondition_reason_code
            == RUNTIME_WRITEBACK_PRECONDITION_REASON_NONE
            && preconditioned_single_flight
        {
            if let Some(writeback_runway) = writeback_runway {
                let (reason_code, lag_bytes) = Self::classify_writeback_precondition(
                    writeback_runway,
                    request.operation.committed_end_bytes,
                );
                request
                    .submitted
                    .timing
                    .commit_intent_writeback_precondition_reason_code = if reason_code
                    == RUNTIME_WRITEBACK_PRECONDITION_REASON_NONE
                    && runtime_elapsed_ns(request.submitted_at) > 0
                {
                    RUNTIME_WRITEBACK_PRECONDITION_REASON_READY_AT_FLUSH
                } else {
                    reason_code
                };
                request
                    .submitted
                    .timing
                    .commit_intent_writeback_precondition_lag_bytes = lag_bytes;
            }
        }

        // Only the diagnostic queue clock moves. The first write and its
        // original deadline still cover the entire local hold.
        let residence_ns = request.submitted_at.restart();
        request.submitted.timing.commit_intent_residence_ns = if preconditioned_single_flight {
            request
                .submitted
                .timing
                .commit_intent_writeback_precondition_ns = residence_ns;
            0
        } else {
            residence_ns
        };
        request.submitted.timing.commit_intent_residence_reason_code = match reason {
            RuntimeCommitIntentFlushReason::SingleFlightReady => {
                RUNTIME_BARRIER_QUEUE_REASON_ACTIVE_FENCE_RESIDENCE
            }
            RuntimeCommitIntentFlushReason::Pressure => {
                RUNTIME_BARRIER_QUEUE_REASON_SUBMISSION_RING_FULL
            }
            _ => RUNTIME_BARRIER_QUEUE_REASON_NONE,
        };
        request
            .submitted
            .timing
            .commit_intent_oldest_pending_age_ns_at_flush = oldest_pending_age_ns_at_flush;
        request.submitted.timing.commit_intent_coverage_wait_ns = match reason {
            RuntimeCommitIntentFlushReason::TargetReached => oldest_pending_age_ns_at_flush,
            _ => 0,
        };
        request
            .submitted
            .timing
            .commit_intent_pending_count_at_flush = pending_count_at_flush;
        request.submitted.timing.commit_intent_flush_reason_code = reason.code();
        request.submitted.timing.commit_intent_target_groups = target_groups;
        request.submitted.timing.commit_intent_missing_target_groups = missing_target_groups;
        request
            .submitted
            .timing
            .commit_intent_target_not_safe_reason_code = target_not_safe_reason_code;
        request
            .submitted
            .timing
            .commit_intent_deadline_slack_at_flush_ns = deadline_slack_at_flush_ns;
        request
            .submitted
            .timing
            .commit_intent_predicted_safe_fence_floor_ns = if request.deadline_budget_ns == 0 {
            0
        } else {
            self.barrier_deadline_guard_ns
        };
        let fragmented_groups = pending_total_at_flush.saturating_sub(pending_count_at_flush);
        request.submitted.timing.commit_intent_ready_prefix_issued =
            u64::from(self.preconditioned_single_flight_conveyor && fragmented_groups > 0);
        request
            .submitted
            .timing
            .commit_intent_ready_prefix_fragmentation_groups = fragmented_groups;
    }

    fn record_writeback_runway_snapshot(
        timing: &mut RuntimeDurabilitySubmitTiming,
        runway: RuntimeWritebackRunwaySnapshot,
        target_end_bytes: u64,
    ) {
        timing.commit_intent_writeback_enqueued_end_bytes = runway.enqueued_end_bytes;
        timing.commit_intent_writeback_submitted_end_bytes = runway.barrier_submitted_end_bytes;
        timing.commit_intent_writeback_completed_end_at_flush_bytes = runway.completed_end_bytes;
        timing.commit_intent_next_barrier_target_bytes = target_end_bytes;
        timing.commit_intent_writeback_submission_spin_budget_ns =
            runway.submission_lead_spin_budget_ns;
        timing.commit_intent_writeback_submission_spin_ns = runway.submission_lead_spin_ns;
        timing.commit_intent_writeback_submission_spin_iterations =
            runway.submission_lead_spin_iterations;
        timing.commit_intent_writeback_submission_spin_progress_bytes =
            runway.submission_lead_spin_progress_bytes;
        timing.commit_intent_writeback_submission_spin_progress_observed =
            u64::from(runway.submission_lead_spin_progress_observed);
        timing.commit_intent_writeback_submission_spin_target_submitted =
            u64::from(runway.submission_lead_spin_target_submitted);
        timing.commit_intent_writeback_submission_spin_suppressed =
            u64::from(runway.submission_lead_spin_suppressed);
        timing.commit_intent_writeback_worker_idle_while_lagging =
            u64::from(runway.worker_idle_while_lagging);
        timing.commit_intent_writeback_active_op_code = runway.active_op_code;
        timing.commit_intent_writeback_active_range_start_bytes = runway.active_range_start_bytes;
        timing.commit_intent_writeback_active_range_end_bytes = runway.active_range_end_bytes;
        timing.commit_intent_writeback_active_op_elapsed_ns = runway.active_op_elapsed_ns;
        timing.commit_intent_writeback_last_progress_age_ns = runway.last_progress_age_ns;
        timing.commit_intent_writeback_effective_bytes_per_sec = runway.effective_bytes_per_sec;
    }

    #[inline(always)]
    fn classify_writeback_precondition(
        runway: RuntimeWritebackRunwaySnapshot,
        target_end_bytes: u64,
    ) -> (u64, u64) {
        if target_end_bytes > runway.enqueued_end_bytes {
            return (
                RUNTIME_WRITEBACK_PRECONDITION_REASON_NOT_ENQUEUED,
                target_end_bytes.saturating_sub(runway.enqueued_end_bytes),
            );
        }
        if target_end_bytes > runway.barrier_submitted_end_bytes {
            if target_end_bytes <= runway.submission_started_end_bytes {
                return (
                    RUNTIME_WRITEBACK_PRECONDITION_REASON_WORKER_ACTIVE_LAGGING,
                    target_end_bytes.saturating_sub(runway.completed_end_bytes),
                );
            }
            return (
                RUNTIME_WRITEBACK_PRECONDITION_REASON_NOT_SUBMITTED,
                target_end_bytes.saturating_sub(runway.barrier_submitted_end_bytes),
            );
        }
        if target_end_bytes <= runway.completed_end_bytes {
            return (RUNTIME_WRITEBACK_PRECONDITION_REASON_NONE, 0);
        }
        let lag_bytes = target_end_bytes.saturating_sub(runway.completed_end_bytes);
        if runway.worker_idle_while_lagging {
            return (
                RUNTIME_WRITEBACK_PRECONDITION_REASON_WORKER_IDLE_WHILE_LAGGING,
                lag_bytes,
            );
        }
        if runway.worker_active {
            return (
                RUNTIME_WRITEBACK_PRECONDITION_REASON_WORKER_ACTIVE_LAGGING,
                lag_bytes,
            );
        }
        (
            RUNTIME_WRITEBACK_PRECONDITION_REASON_COMPLETED_LAGGING,
            lag_bytes,
        )
    }

    fn default_writeback_runway_snapshot(&self) -> RuntimeWritebackRunwaySnapshot {
        RuntimeWritebackRunwaySnapshot {
            completed_end_bytes: self.state.committed_end_bytes,
            ..RuntimeWritebackRunwaySnapshot::default()
        }
    }

    #[inline(always)]
    fn writeback_submission_progress_cursor(runway: RuntimeWritebackRunwaySnapshot) -> u64 {
        runway
            .barrier_submitted_end_bytes
            .max(runway.submission_started_end_bytes)
            .max(runway.completed_end_bytes)
    }

    #[inline(always)]
    fn writeback_submission_lead_wait_needed(
        runway: RuntimeWritebackRunwaySnapshot,
        target_end_bytes: u64,
    ) -> bool {
        target_end_bytes <= runway.enqueued_end_bytes
            && target_end_bytes > runway.barrier_submitted_end_bytes
    }

    fn annotate_writeback_submission_lead_spin(
        mut runway: RuntimeWritebackRunwaySnapshot,
        initial_runway: RuntimeWritebackRunwaySnapshot,
        target_end_bytes: u64,
        waited_for_submission: bool,
        spin_ns: u64,
        spin_iterations: u64,
    ) -> RuntimeWritebackRunwaySnapshot {
        let progress_bytes = Self::writeback_submission_progress_cursor(runway)
            .saturating_sub(Self::writeback_submission_progress_cursor(initial_runway));
        runway.submission_lead_spin_budget_ns = RUNTIME_WRITEBACK_SUBMISSION_LEAD_SPIN_NS;
        runway.submission_lead_spin_ns = spin_ns;
        runway.submission_lead_spin_iterations = spin_iterations;
        runway.submission_lead_spin_progress_bytes = progress_bytes;
        runway.submission_lead_spin_progress_observed = progress_bytes > 0;
        runway.submission_lead_spin_target_submitted =
            target_end_bytes <= runway.barrier_submitted_end_bytes;
        runway.submission_lead_spin_suppressed = waited_for_submission
            && spin_ns == 0
            && spin_iterations == 0
            && Self::writeback_submission_lead_wait_needed(initial_runway, target_end_bytes);
        runway
    }

    fn snapshot_writeback_runway_for_precondition_target(
        &self,
        target_end_bytes: u64,
        wait_for_submission: bool,
    ) -> RuntimeWritebackRunwaySnapshot {
        let Some(worker) = &self.writeback_worker else {
            return self.default_writeback_runway_snapshot();
        };
        let initial_runway = worker.snapshot_runway();
        if !wait_for_submission || RUNTIME_WRITEBACK_SUBMISSION_LEAD_SPIN_NS == 0 {
            return Self::annotate_writeback_submission_lead_spin(
                initial_runway,
                initial_runway,
                target_end_bytes,
                wait_for_submission,
                0,
                0,
            );
        }
        let started = std::time::Instant::now();
        let mut runway = initial_runway;
        let mut spin_iterations = 0u64;
        while Self::writeback_submission_lead_wait_needed(runway, target_end_bytes)
            && started.elapsed().as_nanos() < u128::from(RUNTIME_WRITEBACK_SUBMISSION_LEAD_SPIN_NS)
        {
            std::hint::spin_loop();
            spin_iterations = spin_iterations.saturating_add(1);
            runway = worker.snapshot_runway();
        }
        let spin_ns = if spin_iterations == 0 {
            0
        } else {
            started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
        };
        Self::annotate_writeback_submission_lead_spin(
            runway,
            initial_runway,
            target_end_bytes,
            wait_for_submission,
            spin_ns,
            spin_iterations,
        )
    }

    fn note_single_flight_writeback_precondition_state(&mut self, ready_prefix_len: usize) {
        if self.pending_barrier_requests.is_empty() || !self.preconditioned_single_flight_conveyor {
            return;
        }
        let pending_len = self.pending_barrier_requests.len();
        if ready_prefix_len > 0 && ready_prefix_len < pending_len {
            let runway = self
                .writeback_worker
                .as_ref()
                .map(|worker| worker.snapshot_runway())
                .unwrap_or_else(|| self.default_writeback_runway_snapshot());
            for request in self
                .pending_barrier_requests
                .iter_mut()
                .take(ready_prefix_len)
            {
                Self::record_writeback_runway_snapshot(
                    &mut request.submitted.timing,
                    runway,
                    request.operation.committed_end_bytes,
                );
                request
                    .submitted
                    .timing
                    .commit_intent_writeback_precondition_reason_code =
                    RUNTIME_WRITEBACK_PRECONDITION_REASON_READY_PREFIX_HELD_FOR_COHORT;
                request
                    .submitted
                    .timing
                    .commit_intent_writeback_precondition_lag_bytes = 0;
                request
                    .submitted
                    .timing
                    .commit_intent_writeback_precondition_held_groups =
                    (pending_len - ready_prefix_len) as u64;
            }
        }
        let Some(target_end_bytes) = self
            .pending_barrier_requests
            .get(ready_prefix_len)
            .map(|request| request.operation.committed_end_bytes)
        else {
            return;
        };
        let runway = self.snapshot_writeback_runway_for_precondition_target(target_end_bytes, true);
        let Some(request) = self.pending_barrier_requests.get_mut(ready_prefix_len) else {
            return;
        };
        Self::record_writeback_runway_snapshot(
            &mut request.submitted.timing,
            runway,
            target_end_bytes,
        );
        let (reason_code, lag_bytes) =
            Self::classify_writeback_precondition(runway, target_end_bytes);
        request
            .submitted
            .timing
            .commit_intent_writeback_precondition_reason_code = reason_code;
        request
            .submitted
            .timing
            .commit_intent_writeback_precondition_lag_bytes = lag_bytes;
        request
            .submitted
            .timing
            .commit_intent_writeback_precondition_held_groups =
            pending_len.saturating_sub(ready_prefix_len) as u64;
        request
            .submitted
            .timing
            .commit_intent_ready_prefix_zero_observed = u64::from(ready_prefix_len == 0);
    }

    pub(in crate::runtime::durability::appender) fn pending_commit_intent_deadline_due(
        &self,
    ) -> bool {
        self.pending_barrier_requests
            .front()
            .is_some_and(|request| {
                request.deadline_budget_ns != 0
                    && self.commit_intent_deadline_due_at(
                        request,
                        RuntimeTimingStart::capture_always(),
                    )
            })
    }

    #[inline]
    pub(in crate::runtime::durability) fn commit_intent_deadline_due_at(
        &self,
        request: &RuntimeBarrierRequest,
        now: RuntimeTimingStart,
    ) -> bool {
        if request.deadline_budget_ns == 0 {
            return false;
        }
        let issue_by_ns = request
            .deadline_budget_ns
            .saturating_sub(self.barrier_deadline_guard_ns);
        request.deadline_started_at.duration_until_ns(now) >= issue_by_ns
    }

    pub(in crate::runtime::durability::appender) fn flush_pending_commit_intents_if_deadline_due(
        &mut self,
    ) -> Result<usize> {
        if let Some(stop) = &self.local_release_expiry {
            return Err(stop.error());
        }
        if self.pending_commit_intent_deadline_due() {
            return self.try_flush_pending_commit_intents_for_reason(
                RuntimeCommitIntentFlushReason::Deadline,
            );
        }
        Ok(0)
    }

    // A mapped follower can inherit the busy interval of its leader.
    // Count that time against optional batching only. Keep the request's
    // real residence, original deadline and ordered issue guard unchanged.
    #[inline]
    pub(in crate::runtime::durability) fn commit_intent_eligibility_start(
        &self,
        request: &RuntimeBarrierRequest,
    ) -> RuntimeTimingStart {
        #[cfg(target_os = "linux")]
        if self.single_flight_conveyor && !self.preconditioned_single_flight_conveyor {
            if let Some(writes) = request.submitted.writes {
                return RuntimeTimingStart::from_instant(
                    writes
                        .origin
                        .min(request.residence_started_at.instant_or_now()),
                );
            }
        }
        request.residence_started_at
    }

    pub(in crate::runtime::durability::appender) fn pending_commit_intent_age_cap_due(
        &self,
    ) -> bool {
        self.commit_intent_max_residence_ns != 0
            && self
                .pending_barrier_requests
                .front()
                .is_some_and(|request| {
                    self.commit_intent_age_due_at(request, RuntimeTimingStart::capture_always())
                })
    }

    #[inline]
    pub(in crate::runtime::durability) fn commit_intent_age_due_at(
        &self,
        request: &RuntimeBarrierRequest,
        now: RuntimeTimingStart,
    ) -> bool {
        self.commit_intent_max_residence_ns != 0
            && self
                .commit_intent_eligibility_start(request)
                .duration_until_ns(now)
                >= self.commit_intent_max_residence_ns
    }

    pub(in crate::runtime::durability) fn flush_pending_commit_intents_if_age_cap_due(
        &mut self,
    ) -> Result<usize> {
        if !self.pending_commit_intent_age_cap_due() {
            return Ok(0);
        }
        if self.single_flight_conveyor {
            let flush_len = self
                .single_flight_flush_len_for_reason(RuntimeCommitIntentFlushReason::OldestAgeCap)?;
            if flush_len > 0 {
                return self.flush_pending_commit_intents_for_reason_limited(
                    RuntimeCommitIntentFlushReason::OldestAgeCap,
                    flush_len,
                );
            }
            return Ok(0);
        }
        self.flush_pending_commit_intents_for_reason_unchecked(
            RuntimeCommitIntentFlushReason::OldestAgeCap,
        )
    }

    pub(in crate::runtime::durability::appender) fn flush_single_flight_pending_if_issue_ready(
        &mut self,
        reason: RuntimeCommitIntentFlushReason,
    ) -> Result<usize> {
        if self.single_flight_conveyor {
            let flush_len = self.single_flight_flush_len_for_reason(reason)?;
            if flush_len > 0 {
                let flush_reason = self.single_flight_release_reason(reason, flush_len);
                return self
                    .flush_pending_commit_intents_for_reason_limited(flush_reason, flush_len);
            }
        }
        Ok(0)
    }

    /// Release a locally held single-flight COMMIT intent when its issue
    /// precondition is already satisfied.
    ///
    /// This is a service-opportunity poll: it may submit a barrier request, but
    /// it does not advance committed state. Ordered completion consumption is
    /// still the only raw-durable visibility boundary.
    pub fn flush_pending_commit_intents_if_issue_ready(&mut self) -> Result<usize> {
        match self.try_issue_pending_commit_intents() {
            Ok(submitted) => Ok(submitted),
            Err(_fallback) if self.preserve_prior_barrier_failure_for_ordered_poll()? => Ok(0),
            Err(fallback) => Err(fallback),
        }
    }

    /// An issue-only service opportunity must not consume a physical failure.
    /// Leave the typed completion in order for the raw completion poll, which
    /// owns durable cursor advancement and partition-vs-shared containment.
    fn preserve_prior_barrier_failure_for_ordered_poll(&mut self) -> Result<bool> {
        let _ = self.collect_available_completions()?;
        let mut expected = self.next_completion_group_id;
        let submitted = self.submitted_but_not_pending_commit_count() as usize;
        for completion in self.ordered_completions.iter().take(submitted) {
            if completion.submitted.group_id != expected {
                return Err(DcqError::HardStop(
                    "runtime barrier completion group id out of order",
                ));
            }
            if completion.result.is_err() {
                return Ok(true);
            }
            expected = expected.saturating_add(1);
        }
        Ok(false)
    }

    fn try_issue_pending_commit_intents(&mut self) -> Result<usize> {
        self.barrier_worker.ensure_not_failed()?;
        self.flush_pending_commit_intents_if_deadline_due()?;
        self.flush_pending_commit_intents_if_age_cap_due()?;
        self.flush_single_flight_pending_if_issue_ready(
            RuntimeCommitIntentFlushReason::SingleFlightReady,
        )
    }

    #[inline]
    fn single_flight_release_reason(
        &self,
        requested: RuntimeCommitIntentFlushReason,
        flush_len: usize,
    ) -> RuntimeCommitIntentFlushReason {
        if flush_len >= self.barrier_max_coalesce.max(1)
            && matches!(
                requested,
                RuntimeCommitIntentFlushReason::SingleFlightLeader
                    | RuntimeCommitIntentFlushReason::SingleFlightReady
            )
        {
            RuntimeCommitIntentFlushReason::TargetReached
        } else {
            requested
        }
    }

    fn single_flight_ready_prefix_len(&self) -> Result<usize> {
        if self.pending_barrier_requests.is_empty() {
            return Ok(0);
        }
        let submitted_not_pending = self.submitted_but_not_pending_commit_count() != 0;
        if submitted_not_pending && !self.preconditioned_single_flight_conveyor {
            return Ok(0);
        }
        if !self.preconditioned_single_flight_conveyor {
            return Ok(self.pending_barrier_requests.len());
        }
        if let Some(writeback_worker) = &self.writeback_worker {
            let completed_end_bytes = writeback_worker.completed_end_bytes();
            let mut ready_prefix_len = 0usize;
            for request in &self.pending_barrier_requests {
                if request.operation.committed_end_bytes > completed_end_bytes {
                    break;
                }
                ready_prefix_len = ready_prefix_len.saturating_add(1);
            }
            if ready_prefix_len == 0 && self.pending_commit_intent_deadline_due() {
                // The writeback worker publishes the registry cursor and then
                // the local atomic under the registry mutex. A deadline poll may
                // land in that tiny publication window; block on the registry
                // only there so stale local readiness cannot false-stop capture.
                return self.single_flight_registry_ready_prefix_len();
            }
            return Ok(ready_prefix_len);
        }
        self.single_flight_registry_ready_prefix_len()
    }

    fn single_flight_registry_ready_prefix_len(&self) -> Result<usize> {
        let mut ready_prefix_len = 0usize;
        for request in &self.pending_barrier_requests {
            if !crate::barrier::writeback_completed_end_covers(
                &self.segment_path,
                request.operation.committed_end_bytes,
            )? {
                break;
            }
            ready_prefix_len = ready_prefix_len.saturating_add(1);
        }
        Ok(ready_prefix_len)
    }

    #[inline(always)]
    fn single_flight_forced_partial_flush_reason(reason: RuntimeCommitIntentFlushReason) -> bool {
        matches!(
            reason,
            RuntimeCommitIntentFlushReason::Deadline
                | RuntimeCommitIntentFlushReason::Explicit
                | RuntimeCommitIntentFlushReason::Pressure
                | RuntimeCommitIntentFlushReason::CaptureConservation
                | RuntimeCommitIntentFlushReason::RawStageResourcePressure
                | RuntimeCommitIntentFlushReason::StrictLowRate
                | RuntimeCommitIntentFlushReason::WaitForCommit
                | RuntimeCommitIntentFlushReason::Terminal
                | RuntimeCommitIntentFlushReason::Idle
                | RuntimeCommitIntentFlushReason::RollCritical
                | RuntimeCommitIntentFlushReason::OldestAgeCap
        )
    }

    fn single_flight_flush_len_for_reason(
        &mut self,
        reason: RuntimeCommitIntentFlushReason,
    ) -> Result<usize> {
        let submitted_not_pending = self.submitted_but_not_pending_commit_count() != 0;
        let pending_len = self.pending_barrier_requests.len();
        let target_groups = self.barrier_max_coalesce.max(1);
        if self.preconditioned_single_flight_conveyor
            && submitted_not_pending
            && pending_len < target_groups
            && !self.pending_commit_intent_deadline_due()
            && !Self::single_flight_forced_partial_flush_reason(reason)
        {
            return Ok(0);
        }
        let ready_prefix_len = self.single_flight_ready_prefix_len()?;
        if ready_prefix_len == 0 {
            self.note_single_flight_writeback_precondition_state(ready_prefix_len);
            return Ok(0);
        }
        if ready_prefix_len >= target_groups {
            return Ok(target_groups);
        }
        let deadline_bounded = self
            .pending_barrier_requests
            .front()
            .is_some_and(|request| request.deadline_budget_ns > 0);
        let partial_release_bounded = deadline_bounded || self.commit_intent_max_residence_ns > 0;
        if !self.preconditioned_single_flight_conveyor {
            if ready_prefix_len < pending_len {
                return Err(DcqError::HardStop(
                    "runtime single-flight ready prefix fragmented without writeback precondition",
                ));
            }
            if reason == RuntimeCommitIntentFlushReason::SingleFlightLeader
                && ready_prefix_len == 1
                && pending_len == 1
            {
                return Ok(1);
            }
            if !partial_release_bounded
                || self.pending_commit_intent_deadline_due()
                || Self::single_flight_forced_partial_flush_reason(reason)
            {
                return Ok(ready_prefix_len);
            }
            self.note_single_flight_writeback_precondition_state(ready_prefix_len);
            return Ok(0);
        }
        if !partial_release_bounded && ready_prefix_len == pending_len {
            if submitted_not_pending && !Self::single_flight_forced_partial_flush_reason(reason) {
                self.note_single_flight_writeback_precondition_state(ready_prefix_len);
                return Ok(0);
            }
            return Ok(ready_prefix_len);
        }
        if self.preconditioned_single_flight_conveyor && ready_prefix_len == pending_len {
            if self.pending_commit_intent_deadline_due()
                || Self::single_flight_forced_partial_flush_reason(reason)
            {
                return Ok(ready_prefix_len);
            }
            self.note_single_flight_writeback_precondition_state(ready_prefix_len);
            return Ok(0);
        }
        if self.pending_commit_intent_deadline_due()
            || Self::single_flight_forced_partial_flush_reason(reason)
        {
            return Ok(ready_prefix_len);
        }
        if reason == RuntimeCommitIntentFlushReason::SingleFlightLeader
            && ready_prefix_len == 1
            && pending_len == 1
            && !partial_release_bounded
        {
            return Ok(1);
        }
        self.note_single_flight_writeback_precondition_state(ready_prefix_len);
        Ok(0)
    }

    pub(in crate::runtime::durability::appender) fn submitted_but_not_pending_commit_count(
        &self,
    ) -> u64 {
        // The newest sealed group may have a reserved ID before it enters either queue.
        self.in_flight_submitted_at
            .len()
            .saturating_sub(self.pending_barrier_requests.len()) as u64
    }

    /// Submit any locally batched COMMIT intents to the runtime barrier worker.
    pub fn flush_pending_commit_intents(&mut self) -> Result<usize> {
        self.flush_pending_commit_intents_for_reason(RuntimeCommitIntentFlushReason::Explicit)
    }

    /// Submit locally batched COMMIT intents with a reason code for telemetry.
    pub fn flush_pending_commit_intents_for_reason(
        &mut self,
        reason: RuntimeCommitIntentFlushReason,
    ) -> Result<usize> {
        self.barrier_worker
            .ensure_not_failed()
            .and_then(|()| self.try_flush_pending_commit_intents_for_reason(reason))
            .map_err(|error| self.prior_barrier_error_or(error))
    }

    fn try_flush_pending_commit_intents_for_reason(
        &mut self,
        reason: RuntimeCommitIntentFlushReason,
    ) -> Result<usize> {
        if self.single_flight_conveyor {
            let flush_len = self.single_flight_flush_len_for_reason(reason)?;
            if flush_len > 0 {
                return self.flush_pending_commit_intents_for_reason_limited(reason, flush_len);
            }
            if self.pending_commit_intent_deadline_due() {
                if self.preconditioned_single_flight_conveyor {
                    return Err(DcqError::HardStop(
                        "RAW_WRITEBACK_PRECONDITION_DEADLINE: preconditioned single-flight barrier target missed writeback precondition before durability deadline",
                    ));
                }
                self.check_single_flight_deadline(RuntimeTimingStart::capture_always())?;
            }
            return Ok(0);
        }
        self.flush_pending_commit_intents_for_reason_unchecked(reason)
    }

    fn check_single_flight_deadline(&mut self, now: RuntimeTimingStart) -> Result<()> {
        // The issue guard requests early dispatch. Only the original
        // fence-start deadline closes admission for the pending prefix.
        let Some(request) = self.pending_barrier_requests.front() else {
            return Ok(());
        };
        if let Some(stop) = &self.local_release_expiry {
            return Err(stop.error());
        }
        if request.deadline_budget_ns == 0 {
            return Ok(());
        }
        let age_ns = request.deadline_started_at.duration_until_ns(now);
        if age_ns <= request.deadline_budget_ns {
            return Ok(());
        }
        // Preserve the first observation before a concurrent completion changes it.
        let started = std::time::Instant::now();
        let mut evidence = self.commit_progress_at_read();
        evidence["decision_age_ns"] = serde_json::json!(age_ns);
        evidence["observation_wall_ns"] =
            serde_json::json!(started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
        let stop = self
            .local_release_expiry
            .insert(Box::new(LocalReleaseExpiry {
                waited_for_prior: request.submitted.timing.in_flight_fence_count_at_submit != 0,
                evidence,
            }));
        Err(stop.error())
    }

    fn flush_pending_commit_intents_for_reason_unchecked(
        &mut self,
        reason: RuntimeCommitIntentFlushReason,
    ) -> Result<usize> {
        let pending_count = self.pending_barrier_requests.len();
        self.flush_pending_commit_intents_for_reason_limited(reason, pending_count)
    }

    fn flush_pending_commit_intents_for_reason_limited(
        &mut self,
        reason: RuntimeCommitIntentFlushReason,
        limit: usize,
    ) -> Result<usize> {
        if limit == 0 {
            return Ok(0);
        }
        let release_time = RuntimeTimingStart::capture_always();
        if self.single_flight_conveyor && !self.preconditioned_single_flight_conveyor {
            // A late leader receipt can make the whole release eligible.
            // Keep expired followers local and charged on both send paths.
            self.check_single_flight_deadline(release_time)?;
        }
        let pending_count_at_flush = self.pending_barrier_requests.len() as u64;
        let pending_released_count = pending_count_at_flush.min(limit as u64);
        let oldest_pending_age_ns_at_flush = self
            .pending_barrier_requests
            .front()
            .map(|request| request.residence_started_at.duration_until_ns(release_time))
            .unwrap_or(0);
        if self.barrier_worker.release_tx.is_some() {
            if !self.single_flight_conveyor
                || self.preconditioned_single_flight_conveyor
                || self.submitted_but_not_pending_commit_count() != 0
                || limit > self.barrier_max_coalesce.max(1)
                || limit > self.pending_barrier_requests.len()
            {
                return Err(DcqError::HardStop(
                    "invalid registered single-flight release",
                ));
            }
            let release = self
                .pending_barrier_requests
                .iter()
                .take(limit)
                .copied()
                .map(|mut request| {
                    self.mark_commit_intent_flush_timing(
                        &mut request,
                        pending_released_count,
                        pending_count_at_flush,
                        oldest_pending_age_ns_at_flush,
                        reason,
                    );
                    request
                });
            self.barrier_worker.submit_ordered_release(release)?;
            drop(self.pending_barrier_requests.drain(..limit));
            return Ok(limit);
        }
        let mut submitted = 0usize;
        while submitted < limit {
            let Some(mut request) = self.pending_barrier_requests.front().copied() else {
                break;
            };
            self.mark_commit_intent_flush_timing(
                &mut request,
                pending_released_count,
                pending_count_at_flush,
                oldest_pending_age_ns_at_flush,
                reason,
            );
            self.barrier_worker.submit_request(request)?;
            self.pending_barrier_requests.pop_front();
            submitted = submitted.saturating_add(1);
        }
        Ok(submitted)
    }
}
