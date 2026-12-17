use super::*;

impl RuntimeDurabilityAppender {
    pub(in crate::runtime::durability::appender) fn submit_raw_capture_payload_batch_async<
        B: RawCapturePayloadBatch + ?Sized,
    >(
        &mut self,
        payloads: &B,
        record_seq_start: u64,
        committed_candidate_seq: u64,
        candidate_disposition_seq_next: u64,
        committed_replay_seq_next: u64,
        raw_disposition_seq_next: u64,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        if self.open_raw_block.is_some() {
            return Err(DcqError::FailClosed(
                "raw batch submit cannot run while an incremental raw append unit is open",
            ));
        }
        if payloads.raw_capture_payload_count() == 0 {
            return Err(DcqError::FailClosed(
                "runtime durability appender requires non-empty raw ingress batch",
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
        let max_committable_end = self
            .segment_capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        let write_offset = self.state.reserved_end_bytes;
        let projected_block_bytes =
            super::super::raw::raw_payload_batch_block_bytes(payloads, self.append_limits)?;
        let projected_end = write_offset
            .checked_add(projected_block_bytes)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))?;
        if projected_end > max_committable_end {
            return Err(DcqError::ResourceExhausted(
                "sealed append block exceeds segment capacity",
            ));
        }
        self.mapped_segment
            .maintain_write_pretouch_runway_for_access(projected_end)?;
        let append_started = RuntimeTimingStart::capture();
        let runtime_policy = self.runtime_seal_policy(DcqKind::Raw);
        #[cfg(target_os = "linux")]
        let mut fill = self.provisional_mapped_write(group_id)?;
        let (header, footer) = {
            let segment_window = self
                .mapped_segment
                .tail_window_mut(write_offset, projected_end)?;
            seal_raw_capture_payload_batch_into_segment(
                group_id,
                record_seq_start,
                payloads,
                self.append_limits,
                segment_window,
                runtime_policy,
            )?
        };
        if header.record_seq_start != self.submitted_raw_disposition_seq_next
            || header
                .record_seq_start
                .checked_add(u64::from(header.record_count))
                != Some(raw_disposition_seq_next)
        {
            return Err(DcqError::HardStop(
                "sealed raw sequence range differs from reserved batch",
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
