use super::*;

impl RuntimeDurabilityAppender {
    pub(in crate::runtime::durability::appender) fn submit_homogeneous_record_refs_async(
        &mut self,
        records: &[AppendRecordRef<'_>],
        record_seq_start: u64,
        committed_candidate_seq: u64,
        candidate_disposition_seq_next: u64,
        committed_replay_seq_next: u64,
        raw_disposition_seq_next: u64,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        let Some(first_record) = records.first() else {
            return Err(DcqError::FailClosed(
                "runtime durability appender requires non-empty record batch",
            ));
        };
        if records
            .iter()
            .any(|record| record.kind != first_record.kind)
        {
            return Err(DcqError::FailClosed(
                "runtime durability appender requires homogeneous record kinds",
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

        let dcq_kind = match first_record.kind {
            RecordKind::RawCapture => DcqKind::Raw,
            RecordKind::QuarRaw | RecordKind::QuarDbn => DcqKind::Quarantine,
            _ => DcqKind::Candidate,
        };
        let submit_started = RuntimeTimingStart::capture();
        let group_id = self.state.next_group_id;
        let append_started = RuntimeTimingStart::capture();
        let runtime_policy = self.runtime_seal_policy(dcq_kind);
        let (header, footer) = seal_homogeneous_block_refs_into(
            group_id,
            record_seq_start,
            records,
            self.append_limits,
            &mut self.records_region,
            &mut self.block_bytes,
            runtime_policy,
        )?;
        let append_copy_crc_ns = runtime_elapsed_ns(append_started);
        self.submit_sealed_commit_block_async(RuntimeCommitSubmissionInput {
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
    pub(in crate::runtime::durability::appender) fn submit_homogeneous_fixed32_payload_batch_async(
        &mut self,
        record_kind: RecordKind,
        payloads: &[[u8; 32]],
        record_seq_start: u64,
        committed_candidate_seq: u64,
        candidate_disposition_seq_next: u64,
        committed_replay_seq_next: u64,
        raw_disposition_seq_next: u64,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        if payloads.is_empty() {
            return Err(DcqError::FailClosed(
                "runtime durability appender requires non-empty fixed32 payload batch",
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

        let dcq_kind = match record_kind {
            RecordKind::RawCapture => DcqKind::Raw,
            RecordKind::QuarRaw | RecordKind::QuarDbn => DcqKind::Quarantine,
            _ => DcqKind::Candidate,
        };
        let submit_started = RuntimeTimingStart::capture();
        let group_id = self.state.next_group_id;
        let append_started = RuntimeTimingStart::capture();
        let runtime_policy = self.runtime_seal_policy(dcq_kind);
        let (header, footer) = seal_homogeneous_fixed32_payload_batch_into(
            group_id,
            record_seq_start,
            record_kind,
            payloads,
            self.append_limits,
            &mut self.records_region,
            &mut self.block_bytes,
            runtime_policy,
        )?;
        let append_copy_crc_ns = runtime_elapsed_ns(append_started);
        self.submit_sealed_commit_block_async(RuntimeCommitSubmissionInput {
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
