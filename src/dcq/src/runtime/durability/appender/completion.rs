use super::super::*;

#[derive(Clone, Copy)]
struct OrderedCompletionCursor {
    committed_end_bytes: u64,
    committed_candidate_seq: u64,
    candidate_disposition_seq_next: u64,
    committed_replay_seq_next: u64,
    raw_disposition_seq_next: u64,
    next_completion_group_id: u64,
}

impl RuntimeDurabilityAppender {
    // The worker sends its typed failure before closing admission. An issue-only caller
    // must preserve preceding successes for ordered delivery, even when a send races that close.
    #[cold]
    pub(super) fn prior_barrier_error_or(&mut self, fallback: DcqError) -> DcqError {
        let mut expected = self.next_completion_group_id;
        let submitted = self.submitted_but_not_pending_commit_count() as usize;
        for index in 0..submitted {
            if index == self.ordered_completions.len() {
                if let Err(error) = self.ensure_ordered_completion_spare() {
                    return error;
                }
                match self.barrier_worker.try_recv_completion() {
                    Ok(Some(result)) => self.ordered_completions.push_back(result),
                    _ => break,
                }
            }
            let result = &mut self.ordered_completions[index];
            if result.submitted.group_id != expected {
                return DcqError::HardStop("runtime barrier completion group id out of order");
            }
            if result.result.is_err() {
                // Keep a failed group at its original position so a later successful
                // group cannot cross it after the first caller takes the underlying error.
                return std::mem::replace(
                    &mut result.result,
                    Err(DcqError::HardStop(
                        "runtime barrier failure already reported",
                    )),
                )
                .unwrap_err();
            }
            expected = expected.saturating_add(1);
        }
        fallback
    }

    pub(super) fn collect_available_completions(&mut self) -> Result<bool> {
        loop {
            if self.ordered_completions.len() == self.ordered_completions.capacity() {
                return Ok(false);
            }
            match self.barrier_worker.try_recv_completion() {
                Ok(Some(completion)) => {
                    self.ordered_completions.push_back(completion);
                }
                Ok(None) => return Ok(false),
                Err(barrier_channel::TryRecvError::Disconnected) => return Ok(true),
                Err(barrier_channel::TryRecvError::Empty) => unreachable!("Empty maps to None"),
            }
        }
    }

    pub(super) fn pending_deadline_needs_prior_completion(&self) -> bool {
        self.single_flight_conveyor
            && !self.preconditioned_single_flight_conveyor
            && !self.pending_barrier_requests.is_empty()
            && self.submitted_but_not_pending_commit_count() != 0
            && self.pending_commit_intent_deadline_due()
    }

    pub(crate) fn ensure_async_submission_capacity(&mut self) -> Result<()> {
        if let Err(worker_error) = self.barrier_worker.ensure_not_failed() {
            return Err(self.prior_barrier_error_or(worker_error));
        }
        self.ensure_local_release_open()
            .map_err(|error| self.prior_barrier_error_or(error))?;
        if self.pending_deadline_needs_prior_completion() {
            let (disconnected, _) = self
                .collect_and_advance_available_completions_to_ready_commits(
                    self.barrier_queue_capacity,
                )?;
            self.ensure_no_missing_barrier_completion_after_disconnect(disconnected)?;
        }
        self.flush_pending_commit_intents_if_deadline_due()
            .map_err(|error| self.prior_barrier_error_or(error))?;
        self.flush_pending_commit_intents_if_age_cap_due()
            .map_err(|error| self.prior_barrier_error_or(error))?;
        self.flush_pending_commit_intents_if_enqueue_full()
            .map_err(|error| self.prior_barrier_error_or(error))?;
        if self.in_flight_commit_count() < self.barrier_queue_capacity as u64 {
            return self.ensure_commit_intent_enqueue_spare_after_pressure_service();
        }
        if self.single_flight_conveyor {
            self.flush_single_flight_pending_if_issue_ready(
                RuntimeCommitIntentFlushReason::Pressure,
            )
            .map_err(|error| self.prior_barrier_error_or(error))?;
        } else {
            self.flush_pending_commit_intents_for_reason(RuntimeCommitIntentFlushReason::Pressure)?;
        }
        let (barrier_disconnected, _) =
            self.collect_and_advance_available_completions_to_ready_commits(usize::MAX)?;
        self.ensure_no_missing_barrier_completion_after_disconnect(barrier_disconnected)?;
        self.flush_single_flight_pending_if_issue_ready(
            RuntimeCommitIntentFlushReason::SingleFlightReady,
        )
        .map_err(|error| self.prior_barrier_error_or(error))?;
        if self.in_flight_commit_count() < self.barrier_queue_capacity as u64 {
            return self.ensure_commit_intent_enqueue_spare_after_pressure_service();
        }
        Err(DcqError::BarrierPressure(crate::BarrierPressure::InFlight))
    }

    fn ensure_commit_intent_enqueue_spare_after_pressure_service(&mut self) -> Result<()> {
        match self.ensure_commit_intent_enqueue_spare() {
            Ok(()) => Ok(()),
            Err(DcqError::BarrierPressure(crate::BarrierPressure::Pending)) => {
                self.service_commit_intent_enqueue_pressure()?;
                self.ensure_commit_intent_enqueue_spare()
            }
            Err(error) => Err(error),
        }
    }

    #[cold]
    fn service_commit_intent_enqueue_pressure(&mut self) -> Result<()> {
        if self.single_flight_conveyor {
            self.flush_single_flight_pending_if_issue_ready(
                RuntimeCommitIntentFlushReason::Pressure,
            )
            .map_err(|error| self.prior_barrier_error_or(error))?;
        } else {
            self.flush_pending_commit_intents_for_reason(RuntimeCommitIntentFlushReason::Pressure)?;
        }
        let (barrier_disconnected, _) = self
            .collect_and_advance_available_completions_to_ready_commits(
                self.barrier_queue_capacity,
            )?;
        self.ensure_no_missing_barrier_completion_after_disconnect(barrier_disconnected)?;
        self.flush_single_flight_pending_if_issue_ready(
            RuntimeCommitIntentFlushReason::SingleFlightReady,
        )
        .map_err(|error| self.prior_barrier_error_or(error))?;
        Ok(())
    }

    pub(super) fn ensure_no_missing_barrier_completion_after_disconnect(
        &self,
        barrier_disconnected: bool,
    ) -> Result<()> {
        if barrier_disconnected && self.in_flight_commit_count() > 0 {
            return Err(DcqError::HardStop(
                "runtime barrier worker dropped completion channel",
            ));
        }
        Ok(())
    }

    pub(super) fn drain_ready_commits_into_bounded(
        &mut self,
        out: &mut Vec<RuntimeDurabilityCommitCompletion>,
        max_commits: usize,
    ) -> usize {
        let mut drained = 0usize;
        while drained < max_commits {
            let Some(commit) = self.ready_commits.pop_front() else {
                break;
            };
            out.push(commit);
            drained += 1;
        }
        drained
    }

    pub(super) fn take_ready_commit(
        &mut self,
        target_group_id: u64,
    ) -> Option<RuntimeDurabilityCommitCompletion> {
        let position = self
            .ready_commits
            .iter()
            .position(|commit| commit.committed_group_id == target_group_id)?;
        self.ready_commits.remove(position)
    }

    pub(super) fn advance_ordered_completions(&mut self) -> Result<()> {
        while self.advance_one_ordered_completion()? {}
        Ok(())
    }

    pub(super) fn collect_and_advance_available_completions_to_ready_commits(
        &mut self,
        max_completions: usize,
    ) -> Result<(bool, usize)> {
        let mut cursor = self.ordered_completion_cursor();
        let mut advanced = match self
            .advance_ordered_completions_to_ready_bounded_with_cursor(max_completions, &mut cursor)
        {
            Ok(advanced) => advanced,
            Err(error) => {
                self.publish_ordered_completion_cursor(cursor);
                return Err(error);
            }
        };
        while advanced < max_completions {
            match self.barrier_worker.try_recv_completion() {
                Ok(Some(completion)) => {
                    if let Err(error) = Self::ensure_ordered_completion_group_id_at(
                        &cursor,
                        completion.submitted.group_id,
                    ) {
                        if self.ensure_ordered_completion_spare().is_ok() {
                            self.ordered_completions.push_back(completion);
                        }
                        self.publish_ordered_completion_cursor(cursor);
                        return Err(error);
                    }
                    if completion.result.is_err() {
                        self.publish_ordered_completion_cursor(cursor);
                        return Self::return_barrier_completion_error(completion);
                    }
                    if let Err(error) = self.ensure_ready_commit_spare() {
                        if self.ensure_ordered_completion_spare().is_ok() {
                            self.ordered_completions.push_back(completion);
                        }
                        self.publish_ordered_completion_cursor(cursor);
                        return Err(error);
                    }
                    if let Err(error) = self
                        .advance_ordered_completion_to_ready_after_spare_with_cursor(
                            completion,
                            &mut cursor,
                        )
                    {
                        self.publish_ordered_completion_cursor(cursor);
                        return Err(error);
                    }
                    advanced += 1;
                }
                Ok(None) => {
                    self.publish_ordered_completion_cursor(cursor);
                    return Ok((false, advanced));
                }
                Err(barrier_channel::TryRecvError::Disconnected) => {
                    self.publish_ordered_completion_cursor(cursor);
                    return Ok((true, advanced));
                }
                Err(barrier_channel::TryRecvError::Empty) => unreachable!("Empty maps to None"),
            }
        }
        self.publish_ordered_completion_cursor(cursor);
        Ok((false, advanced))
    }

    pub(super) fn collect_and_advance_available_completions_into(
        &mut self,
        out: &mut Vec<RuntimeDurabilityCommitCompletion>,
        max_completions: usize,
    ) -> Result<(bool, usize)> {
        self.collect_and_advance_available_completions_into_batched(out, max_completions)
    }

    fn collect_and_advance_available_completions_into_batched(
        &mut self,
        out: &mut Vec<RuntimeDurabilityCommitCompletion>,
        max_completions: usize,
    ) -> Result<(bool, usize)> {
        let mut cursor = self.ordered_completion_cursor();
        let mut advanced = match self.advance_ordered_completions_into_bounded_with_cursor(
            out,
            max_completions,
            &mut cursor,
        ) {
            Ok(advanced) => advanced,
            Err(error) => {
                self.publish_ordered_completion_cursor(cursor);
                return Err(error);
            }
        };
        while advanced < max_completions {
            match self.barrier_worker.try_recv_completion() {
                Ok(Some(completion)) => {
                    if let Err(error) = Self::ensure_ordered_completion_group_id_at(
                        &cursor,
                        completion.submitted.group_id,
                    ) {
                        if self.ensure_ordered_completion_spare().is_ok() {
                            self.ordered_completions.push_back(completion);
                        }
                        self.publish_ordered_completion_cursor(cursor);
                        return Err(error);
                    }
                    if let Err(error) =
                        self.advance_ordered_completion_with_cursor(completion, &mut cursor, out)
                    {
                        self.publish_ordered_completion_cursor(cursor);
                        return Err(error);
                    }
                    advanced += 1;
                }
                Ok(None) => {
                    self.publish_ordered_completion_cursor(cursor);
                    return Ok((false, advanced));
                }
                Err(barrier_channel::TryRecvError::Disconnected) => {
                    self.publish_ordered_completion_cursor(cursor);
                    return Ok((true, advanced));
                }
                Err(barrier_channel::TryRecvError::Empty) => unreachable!("Empty maps to None"),
            }
        }
        self.publish_ordered_completion_cursor(cursor);
        Ok((false, advanced))
    }

    fn advance_ordered_completions_into_bounded_with_cursor(
        &mut self,
        out: &mut Vec<RuntimeDurabilityCommitCompletion>,
        max_completions: usize,
        cursor: &mut OrderedCompletionCursor,
    ) -> Result<usize> {
        let mut advanced = 0usize;
        while advanced < max_completions {
            let Some(front) = self.ordered_completions.front() else {
                break;
            };
            Self::ensure_ordered_completion_group_id_at(cursor, front.submitted.group_id)?;
            let completion = self.ordered_completions.pop_front().expect("front checked");
            self.advance_ordered_completion_with_cursor(completion, cursor, out)?;
            advanced += 1;
        }
        Ok(advanced)
    }

    fn advance_ordered_completions_to_ready_bounded_with_cursor(
        &mut self,
        max_completions: usize,
        cursor: &mut OrderedCompletionCursor,
    ) -> Result<usize> {
        let mut advanced = 0usize;
        while advanced < max_completions {
            let Some(front) = self.ordered_completions.front() else {
                break;
            };
            Self::ensure_ordered_completion_group_id_at(cursor, front.submitted.group_id)?;
            if front.result.is_err() {
                let completion = self.ordered_completions.pop_front().expect("front checked");
                return Self::return_barrier_completion_error(completion);
            }
            self.ensure_ready_commit_spare()?;
            let completion = self.ordered_completions.pop_front().expect("front checked");
            self.advance_ordered_completion_to_ready_after_spare_with_cursor(completion, cursor)?;
            advanced += 1;
        }
        Ok(advanced)
    }

    fn advance_one_ordered_completion(&mut self) -> Result<bool> {
        let Some(commit) = self.take_one_ordered_completion()? else {
            return Ok(false);
        };
        self.ready_commits.push_back(commit);
        Ok(true)
    }

    fn ensure_ordered_completion_group_id(&self, group_id: u64) -> Result<()> {
        if group_id != self.next_completion_group_id {
            return Err(DcqError::HardStop(
                "runtime barrier completion order violated per-partition group order",
            ));
        }
        Ok(())
    }

    fn ensure_ordered_completion_group_id_at(
        cursor: &OrderedCompletionCursor,
        group_id: u64,
    ) -> Result<()> {
        if group_id != cursor.next_completion_group_id {
            return Err(DcqError::HardStop(
                "runtime barrier completion order violated per-partition group order",
            ));
        }
        Ok(())
    }

    fn advance_ordered_completion_after_order_check(
        &mut self,
        completion: RuntimeBarrierCompletion,
    ) -> Result<RuntimeDurabilityCommitCompletion> {
        completion.result?;
        let submitted = completion.submitted;
        let _ = self.in_flight_submitted_at.pop_front();
        let ordered_started = self.runtime_timing_start();
        let completion_observation_lag_ns =
            runtime_duration_ns(completion.completed_at, ordered_started);
        let committed_block_bytes = submitted.committed_block_bytes(self.state.committed_end_bytes);
        self.state.committed_end_bytes = submitted.committed_end_bytes;
        self.state.committed_candidate_seq = submitted.committed_candidate_seq;
        self.state.candidate_disposition_seq_next = submitted.candidate_disposition_seq_next;
        self.state.committed_replay_seq_next = submitted.committed_replay_seq_next;
        self.state.raw_disposition_seq_next = submitted.raw_disposition_seq_next;
        self.next_completion_group_id = self
            .next_completion_group_id
            .checked_add(1)
            .ok_or(DcqError::HardStop("committed_group_id overflow"))?;
        let mut timing = completion.timing;
        timing.ordered_cursor_advance_ns = runtime_elapsed_ns(ordered_started);
        timing.completion_observation_lag_ns = completion_observation_lag_ns;
        Ok(RuntimeDurabilityCommitCompletion {
            committed_group_id: submitted.group_id,
            committed_end_bytes: submitted.committed_end_bytes,
            committed_block_bytes,
            committed_candidate_seq: submitted.committed_candidate_seq,
            candidate_disposition_seq_next: submitted.candidate_disposition_seq_next,
            committed_replay_seq_next: submitted.committed_replay_seq_next,
            raw_disposition_seq_next: submitted.raw_disposition_seq_next,
            timing,
        })
    }

    fn return_barrier_completion_error<T>(completion: RuntimeBarrierCompletion) -> Result<T> {
        let RuntimeBarrierCompletion { result, .. } = completion;
        match result {
            Ok(()) => unreachable!("barrier completion result checked as error"),
            Err(error) => Err(error),
        }
    }

    fn ordered_completion_cursor(&self) -> OrderedCompletionCursor {
        OrderedCompletionCursor {
            committed_end_bytes: self.state.committed_end_bytes,
            committed_candidate_seq: self.state.committed_candidate_seq,
            candidate_disposition_seq_next: self.state.candidate_disposition_seq_next,
            committed_replay_seq_next: self.state.committed_replay_seq_next,
            raw_disposition_seq_next: self.state.raw_disposition_seq_next,
            next_completion_group_id: self.next_completion_group_id,
        }
    }

    fn publish_ordered_completion_cursor(&mut self, cursor: OrderedCompletionCursor) {
        self.state.committed_end_bytes = cursor.committed_end_bytes;
        self.state.committed_candidate_seq = cursor.committed_candidate_seq;
        self.state.candidate_disposition_seq_next = cursor.candidate_disposition_seq_next;
        self.state.committed_replay_seq_next = cursor.committed_replay_seq_next;
        self.state.raw_disposition_seq_next = cursor.raw_disposition_seq_next;
        self.next_completion_group_id = cursor.next_completion_group_id;
    }

    fn advance_ordered_completion_commit_with_cursor(
        &mut self,
        completion: RuntimeBarrierCompletion,
        cursor: &mut OrderedCompletionCursor,
    ) -> Result<RuntimeDurabilityCommitCompletion> {
        completion.result?;
        let submitted = completion.submitted;
        let next_completion_group_id = cursor
            .next_completion_group_id
            .checked_add(1)
            .ok_or(DcqError::HardStop("committed_group_id overflow"))?;
        let _ = self.in_flight_submitted_at.pop_front();
        let ordered_started = self.runtime_timing_start();
        let completion_observation_lag_ns =
            runtime_duration_ns(completion.completed_at, ordered_started);
        let committed_block_bytes = submitted.committed_block_bytes(cursor.committed_end_bytes);
        cursor.committed_end_bytes = submitted.committed_end_bytes;
        cursor.committed_candidate_seq = submitted.committed_candidate_seq;
        cursor.candidate_disposition_seq_next = submitted.candidate_disposition_seq_next;
        cursor.committed_replay_seq_next = submitted.committed_replay_seq_next;
        cursor.raw_disposition_seq_next = submitted.raw_disposition_seq_next;
        cursor.next_completion_group_id = next_completion_group_id;
        let mut timing = completion.timing;
        timing.ordered_cursor_advance_ns = runtime_elapsed_ns(ordered_started);
        timing.completion_observation_lag_ns = completion_observation_lag_ns;
        Ok(RuntimeDurabilityCommitCompletion {
            committed_group_id: submitted.group_id,
            committed_end_bytes: submitted.committed_end_bytes,
            committed_block_bytes,
            committed_candidate_seq: submitted.committed_candidate_seq,
            candidate_disposition_seq_next: submitted.candidate_disposition_seq_next,
            committed_replay_seq_next: submitted.committed_replay_seq_next,
            raw_disposition_seq_next: submitted.raw_disposition_seq_next,
            timing,
        })
    }

    fn advance_ordered_completion_to_ready_after_spare_with_cursor(
        &mut self,
        completion: RuntimeBarrierCompletion,
        cursor: &mut OrderedCompletionCursor,
    ) -> Result<()> {
        let commit = self.advance_ordered_completion_commit_with_cursor(completion, cursor)?;
        self.ready_commits.push_back(commit);
        Ok(())
    }

    fn advance_ordered_completion_with_cursor(
        &mut self,
        completion: RuntimeBarrierCompletion,
        cursor: &mut OrderedCompletionCursor,
        out: &mut Vec<RuntimeDurabilityCommitCompletion>,
    ) -> Result<()> {
        let commit = self.advance_ordered_completion_commit_with_cursor(completion, cursor)?;
        out.push(commit);
        Ok(())
    }

    fn take_one_ordered_completion(&mut self) -> Result<Option<RuntimeDurabilityCommitCompletion>> {
        let Some(front) = self.ordered_completions.front() else {
            return Ok(None);
        };
        self.ensure_ordered_completion_group_id(front.submitted.group_id)?;
        if front.result.is_err() {
            let completion = self.ordered_completions.pop_front().expect("front checked");
            return Self::return_barrier_completion_error(completion);
        }
        self.ensure_ready_commit_spare()?;
        let completion = self.ordered_completions.pop_front().expect("front checked");
        self.advance_ordered_completion_after_order_check(completion)
            .map(Some)
    }
}
