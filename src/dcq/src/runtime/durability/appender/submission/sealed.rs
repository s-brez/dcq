use super::*;

impl RuntimeDurabilityAppender {
    #[cfg(target_os = "linux")]
    #[inline]
    pub(in crate::runtime::durability::appender) fn provisional_mapped_write(
        &mut self,
        group_id: u64,
    ) -> Result<Option<crate::barrier::write_deadline::ProvisionalWrite>> {
        self.mapped_segment
            .writes
            .as_ref()
            .map(|clock| clock.provisional(group_id))
            .transpose()
            .map_err(|error| self.prior_barrier_error_or(error))
    }

    pub(in crate::runtime::durability::appender) fn submit_sealed_commit_block_async(
        &mut self,
        mut input: RuntimeCommitSubmissionInput,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        self.ensure_no_open_raw_block()?;
        let committed_end_target =
            self.committed_end_target_for_block(input.header.block_bytes_total)?;
        if self.block_bytes.len() != input.header.block_bytes_total as usize {
            return Err(DcqError::FailClosed(
                "sealed block buffer length does not match BlockHeader block_bytes_total",
            ));
        }

        self.mapped_segment
            .maintain_write_pretouch_runway_for_access(committed_end_target)?;
        let copy_started = RuntimeTimingStart::capture();
        #[cfg(target_os = "linux")]
        let mut fill = self.provisional_mapped_write(input.header.group_id)?;

        self.mapped_segment
            .copy_from_slice(self.state.reserved_end_bytes, &self.block_bytes)?;
        #[cfg(target_os = "linux")]
        if let Some(mut write) = fill.take() {
            write.accept();
        }
        input.append_copy_crc_ns = input
            .append_copy_crc_ns
            .saturating_add(runtime_elapsed_ns(copy_started));

        self.submit_presealed_commit_block_for_target_async(
            input.header,
            input.footer,
            committed_end_target,
            input.committed_candidate_seq,
            input.candidate_disposition_seq_next,
            input.committed_replay_seq_next,
            input.raw_disposition_seq_next,
            input.append_copy_crc_ns,
            input.submit_started,
        )
    }

    pub(in crate::runtime::durability::appender) fn submit_presealed_commit_block_async(
        &mut self,
        input: RuntimeCommitSubmissionInput,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        let committed_end_target =
            self.committed_end_target_for_block(input.header.block_bytes_total)?;
        self.submit_presealed_commit_block_for_target_async(
            input.header,
            input.footer,
            committed_end_target,
            input.committed_candidate_seq,
            input.candidate_disposition_seq_next,
            input.committed_replay_seq_next,
            input.raw_disposition_seq_next,
            input.append_copy_crc_ns,
            input.submit_started,
        )
    }

    pub(in crate::runtime::durability::appender) fn committed_end_target_for_block(
        &self,
        block_bytes_total: u32,
    ) -> Result<u64> {
        let committed_end_target = self
            .state
            .reserved_end_bytes
            .checked_add(block_bytes_total as u64)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))?;
        let max_committable_end = self
            .segment_capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        if committed_end_target > max_committable_end {
            return Err(DcqError::ResourceExhausted(
                "sealed append block exceeds segment capacity",
            ));
        }
        Ok(committed_end_target)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::runtime::durability::appender) fn submit_presealed_commit_block_for_target_async(
        &mut self,
        header: BlockHeader,
        footer: BlockFooter,
        committed_end_target: u64,
        committed_candidate_seq: u64,
        candidate_disposition_seq_next: u64,
        committed_replay_seq_next: u64,
        raw_disposition_seq_next: u64,
        append_copy_crc_ns: u64,
        submit_started: RuntimeTimingStart,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        let group_id = header.group_id;
        let sealed_range_start = self.state.barrier_submitted_end_bytes;
        let block_proof = RuntimeDurableBlockProof {
            group_id,
            block_start_bytes: sealed_range_start,
            block_end_bytes: committed_end_target,
            block_bytes_total: header.block_bytes_total,
            record_seq_start: header.record_seq_start,
            record_count: header.record_count,
            records_bytes: header.records_bytes,
            tail_pad_bytes: header.tail_pad_bytes,
            record_kind: header.record_kind,
            block_crc32c: footer.block_crc32c,
        };
        self.ensure_async_submission_capacity()?;
        if let Some(writeback_worker) = &self.writeback_worker {
            writeback_worker.submit_sealed_range(RuntimeWritebackRequest {
                start_bytes: sealed_range_start,
                end_bytes: committed_end_target,
            })?;
        }
        let marker_prepare_started = RuntimeTimingStart::capture();
        let in_flight_before_submit = self.in_flight_commit_count();
        let oldest_commit_age_ns_at_submit = self
            .in_flight_submitted_at
            .front()
            .copied()
            .map(runtime_elapsed_ns)
            .unwrap_or(0);
        let checkpoint_snapshot = Self::build_commit_marker_checkpoint_snapshot(
            group_id,
            committed_end_target,
            committed_replay_seq_next,
            raw_disposition_seq_next,
        )?;
        let operation = PreparedBarrierOperation::new(
            group_id,
            committed_end_target,
            committed_candidate_seq,
            committed_replay_seq_next,
            footer.block_crc32c,
            checkpoint_snapshot,
            self.barrier_backend,
        );
        #[cfg(target_os = "linux")]
        let writes = self
            .mapped_segment
            .writes
            .as_ref()
            .map(|clock| clock.window(group_id))
            .transpose()
            .map_err(|error| self.prior_barrier_error_or(error))?;
        let submitted = RuntimeSubmittedCommit {
            #[cfg(target_os = "linux")]
            writes,
            group_id,
            committed_end_bytes: committed_end_target,
            committed_candidate_seq,
            candidate_disposition_seq_next,
            committed_replay_seq_next,
            raw_disposition_seq_next,
            timing: RuntimeDurabilitySubmitTiming {
                append_copy_crc_ns,
                marker_prepare_submit_ns: runtime_elapsed_ns(marker_prepare_started),
                submit_total_ns: runtime_elapsed_ns(submit_started),
                queue_depth_at_submit: in_flight_before_submit.saturating_add(1),
                oldest_commit_age_ns_at_submit,
                in_flight_fence_count_at_submit: u64::from(in_flight_before_submit > 0),
                deadline_ns: 0,
                deadline_budget_ns: 0,
                deadline_slack_at_enqueue_ns: 0,
                ..RuntimeDurabilitySubmitTiming::default()
            },
        };

        let next_group_id = self
            .state
            .next_group_id
            .checked_add(1)
            .ok_or(DcqError::HardStop("committed_group_id overflow"))?;
        #[cfg(target_os = "linux")]
        if let (Some(map), Some(w)) = (&self.mapped_segment.writes, writes) {
            map.reserve(w)
                .map_err(|error| self.prior_barrier_error_or(error))?;
        }
        if let Err(error) = self.submit_commit_intent(operation, submitted) {
            // Earlier groups may have been sent. Only withdraw this newest group if its
            // original request still belongs to the local batching queue.
            if self
                .pending_barrier_requests
                .back()
                .is_some_and(|r| r.submitted.group_id == group_id)
            {
                self.pending_barrier_requests.pop_back();
                self.in_flight_submitted_at.pop_back();
            }
            #[cfg(target_os = "linux")]
            if let (Some(map), Some(w)) = (&self.mapped_segment.writes, writes) {
                if let Err(withdraw_error) = map.withdraw_unsent(w) {
                    return Err(self.prior_barrier_error_or(withdraw_error));
                }
            }
            return Err(self.prior_barrier_error_or(error));
        }
        self.state.next_group_id = next_group_id;
        self.state.reserved_end_bytes = committed_end_target;
        self.state.written_end_bytes = committed_end_target;
        self.state.barrier_submitted_end_bytes = committed_end_target;
        self.submitted_candidate_seq = committed_candidate_seq;
        self.submitted_candidate_disposition_seq_next = candidate_disposition_seq_next;
        self.submitted_replay_seq = committed_replay_seq_next;
        self.submitted_raw_disposition_seq_next = raw_disposition_seq_next;
        Ok(RuntimeDurabilityPendingCommit {
            group_id,
            barrier_submitted_end_bytes: committed_end_target,
            submitted_block_bytes: header.block_bytes_total as u64,
            raw_disposition_seq_next,
            block_proof,
        })
    }
}
