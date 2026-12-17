use super::*;

impl RuntimeDurabilityAppender {
    pub(in crate::runtime::durability::appender) fn submit_normalized_dbn_payload_batch_async<
        B: NormalizedDbnPayloadBatch + ?Sized,
    >(
        &mut self,
        payloads: &B,
        record_seq_start: u64,
        committed_candidate_seq: u64,
        candidate_disposition_seq_next: u64,
        committed_replay_seq_next: u64,
        raw_disposition_seq_next: u64,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        self.submit_normalized_dbn_payload_batch_async_with_sealer(
            payloads,
            record_seq_start,
            committed_candidate_seq,
            candidate_disposition_seq_next,
            committed_replay_seq_next,
            raw_disposition_seq_next,
            seal_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn,
        )
    }

    pub(in crate::runtime::durability::appender) fn submit_trusted_normalized_dbn_payload_batch_async<
        B: TrustedNormalizedDbnPayloadBatch + ?Sized,
    >(
        &mut self,
        payloads: &B,
        record_seq_start: u64,
        committed_candidate_seq: u64,
        candidate_disposition_seq_next: u64,
        committed_replay_seq_next: u64,
        raw_disposition_seq_next: u64,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        self.submit_normalized_dbn_payload_batch_async_with_sealer(
            payloads,
            record_seq_start,
            committed_candidate_seq,
            candidate_disposition_seq_next,
            committed_replay_seq_next,
            raw_disposition_seq_next,
            seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::runtime::durability::appender) fn submit_trusted_normalized_dbn_payload_batch_async_with_record_count<
        B: TrustedNormalizedDbnPayloadBatch + ?Sized,
    >(
        &mut self,
        payloads: &B,
        record_seq_start: u64,
        committed_candidate_seq: u64,
        candidate_disposition_seq_next: u64,
        committed_replay_seq_next: u64,
        raw_disposition_seq_next: u64,
        expected_record_delta: u64,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        self.ensure_no_open_raw_block()?;
        if payloads.normalized_dbn_payload_count() == 0 {
            return Err(DcqError::FailClosed(
                "runtime durability appender requires non-empty NORMALIZED_DBN batch",
            ));
        }
        if committed_candidate_seq < self.submitted_candidate_seq
            || candidate_disposition_seq_next < self.submitted_candidate_disposition_seq_next
            || committed_replay_seq_next < self.submitted_replay_seq
            || raw_disposition_seq_next < self.submitted_raw_disposition_seq_next
        {
            return Err(DcqError::HardStop(
                "runtime durability state update regressed monotonic invariants",
            ));
        }
        if candidate_disposition_seq_next > committed_candidate_seq {
            return Err(DcqError::HardStop(
                "runtime durability state update set candidate_disposition_seq_next above committed_candidate_seq",
            ));
        }
        if committed_replay_seq_next > candidate_disposition_seq_next {
            return Err(DcqError::HardStop(
                "runtime durability state update set committed_replay_seq_next above candidate_disposition_seq_next",
            ));
        }
        self.ensure_async_submission_capacity()?;

        let submit_started = RuntimeTimingStart::capture();
        let group_id = self.state.next_group_id;
        let append_started = RuntimeTimingStart::capture();
        let direct_plan =
            normalized_dbn_direct_block_bytes_from_payload_lengths(payloads, self.append_limits)?;
        if direct_plan.caller_record_count != expected_record_delta {
            return Err(DcqError::FailClosed(
                "NORMALIZED_DBN caller record_count does not match candidate sequence delta",
            ));
        }
        let committed_end_target = self
            .state
            .reserved_end_bytes
            .checked_add(direct_plan.block_bytes_total as u64)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))?;
        let max_committable_end = self
            .segment_capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        if committed_end_target > max_committable_end {
            return Err(DcqError::ResourceExhausted(
                "sealed append block exceeds segment capacity",
            ));
        }
        self.mapped_segment
            .maintain_write_pretouch_runway_for_access(committed_end_target)?;
        let runtime_policy = self.runtime_seal_policy(DcqKind::Candidate);
        let seal_plan = TrustedNormalizedDbnSegmentSealPlan {
            records_region_len: direct_plan.records_region_len,
            tail_pad_bytes: direct_plan.tail_pad_bytes,
            block_bytes_total: direct_plan.block_bytes_total,
            caller_record_count: direct_plan.caller_record_count,
        };
        #[cfg(target_os = "linux")]
        let mut fill = self.provisional_mapped_write(group_id)?;
        let (header, footer) = {
            let segment_window = self
                .mapped_segment
                .tail_window_mut(self.state.reserved_end_bytes, committed_end_target)?;
            seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn_preplanned(
                group_id,
                record_seq_start,
                payloads,
                self.append_limits,
                segment_window,
                runtime_policy,
                seal_plan,
            )?
        };
        if u64::from(header.record_count) != direct_plan.caller_record_count {
            return Err(DcqError::FailClosed(
                "NORMALIZED_DBN derived DBN record_count does not match caller metadata",
            ));
        }
        #[cfg(target_os = "linux")]
        if let Some(mut write) = fill.take() {
            write.accept();
        }
        let append_copy_crc_ns = runtime_elapsed_ns(append_started);
        self.submit_presealed_commit_block_async(RuntimeCommitSubmissionInput {
            header,
            footer,
            committed_candidate_seq,
            candidate_disposition_seq_next,
            committed_replay_seq_next,
            raw_disposition_seq_next,
            append_copy_crc_ns,
            submit_started,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_normalized_dbn_payload_batch_async_with_sealer<
        B: NormalizedDbnPayloadBatch + ?Sized,
        F,
    >(
        &mut self,
        payloads: &B,
        record_seq_start: u64,
        committed_candidate_seq: u64,
        candidate_disposition_seq_next: u64,
        committed_replay_seq_next: u64,
        raw_disposition_seq_next: u64,
        seal_payloads: F,
    ) -> Result<RuntimeDurabilityPendingCommit>
    where
        F: FnOnce(
            u64,
            u64,
            &B,
            AppendLimits,
            &mut [u8],
            SealRuntimePolicy,
        ) -> Result<(BlockHeader, BlockFooter)>,
    {
        self.ensure_no_open_raw_block()?;
        if payloads.normalized_dbn_payload_count() == 0 {
            return Err(DcqError::FailClosed(
                "runtime durability appender requires non-empty NORMALIZED_DBN batch",
            ));
        }
        if committed_candidate_seq < self.submitted_candidate_seq
            || candidate_disposition_seq_next < self.submitted_candidate_disposition_seq_next
            || committed_replay_seq_next < self.submitted_replay_seq
            || raw_disposition_seq_next < self.submitted_raw_disposition_seq_next
        {
            return Err(DcqError::HardStop(
                "runtime durability state update regressed monotonic invariants",
            ));
        }
        if candidate_disposition_seq_next > committed_candidate_seq {
            return Err(DcqError::HardStop(
                "runtime durability state update set candidate_disposition_seq_next above committed_candidate_seq",
            ));
        }
        if committed_replay_seq_next > candidate_disposition_seq_next {
            return Err(DcqError::HardStop(
                "runtime durability state update set committed_replay_seq_next above candidate_disposition_seq_next",
            ));
        }
        self.ensure_async_submission_capacity()?;

        let submit_started = RuntimeTimingStart::capture();
        let group_id = self.state.next_group_id;
        let append_started = RuntimeTimingStart::capture();
        let direct_plan =
            normalized_dbn_direct_block_bytes_from_payload_lengths(payloads, self.append_limits)?;
        let expected_record_delta = committed_candidate_seq
            .checked_sub(self.submitted_candidate_seq)
            .ok_or(DcqError::HardStop("candidate record sequence underflow"))?;
        if direct_plan.caller_record_count != expected_record_delta {
            return Err(DcqError::FailClosed(
                "NORMALIZED_DBN caller record_count does not match candidate sequence delta",
            ));
        }
        let committed_end_target = self
            .state
            .reserved_end_bytes
            .checked_add(direct_plan.block_bytes_total as u64)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))?;
        let max_committable_end = self
            .segment_capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        if committed_end_target > max_committable_end {
            return Err(DcqError::ResourceExhausted(
                "sealed append block exceeds segment capacity",
            ));
        }
        self.mapped_segment
            .maintain_write_pretouch_runway_for_access(committed_end_target)?;
        let runtime_policy = self.runtime_seal_policy(DcqKind::Candidate);
        #[cfg(target_os = "linux")]
        let mut fill = self.provisional_mapped_write(group_id)?;
        let (header, footer) = {
            let segment_window = self
                .mapped_segment
                .tail_window_mut(self.state.reserved_end_bytes, committed_end_target)?;
            seal_payloads(
                group_id,
                record_seq_start,
                payloads,
                self.append_limits,
                segment_window,
                runtime_policy,
            )?
        };
        if u64::from(header.record_count) != direct_plan.caller_record_count {
            return Err(DcqError::FailClosed(
                "NORMALIZED_DBN derived DBN record_count does not match caller metadata",
            ));
        }
        #[cfg(target_os = "linux")]
        if let Some(mut write) = fill.take() {
            write.accept();
        }
        let append_copy_crc_ns = runtime_elapsed_ns(append_started);
        self.submit_presealed_commit_block_async(RuntimeCommitSubmissionInput {
            header,
            footer,
            committed_candidate_seq,
            candidate_disposition_seq_next,
            committed_replay_seq_next,
            raw_disposition_seq_next,
            append_copy_crc_ns,
            submit_started,
        })
    }
}
