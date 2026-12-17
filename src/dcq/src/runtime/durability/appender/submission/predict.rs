use super::*;

impl RuntimeDurabilityAppender {
    pub(in crate::runtime::durability::appender) fn predict_committed_end_bytes(
        &mut self,
        kind: RecordKind,
        payload: &[u8],
        metadata: Option<crate::append::AppendRecordMetadata>,
    ) -> Result<u64> {
        let records = [AppendRecordRef {
            kind,
            payload,
            metadata,
        }];
        let runtime_policy = self.runtime_seal_policy(match kind {
            RecordKind::RawCapture => DcqKind::Raw,
            _ => DcqKind::Candidate,
        });
        let (header, _) = seal_homogeneous_block_refs_into(
            self.state.next_group_id,
            0,
            &records,
            self.append_limits,
            &mut self.records_region,
            &mut self.block_bytes,
            runtime_policy,
        )?;
        self.state
            .committed_end_bytes
            .checked_add(header.block_bytes_total as u64)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))
    }

    pub(in crate::runtime::durability::appender) fn predict_submitted_end_bytes(
        &mut self,
        kind: RecordKind,
        payload: &[u8],
        metadata: Option<crate::append::AppendRecordMetadata>,
    ) -> Result<u64> {
        let records = [AppendRecordRef {
            kind,
            payload,
            metadata,
        }];
        let runtime_policy = self.runtime_seal_policy(match kind {
            RecordKind::RawCapture => DcqKind::Raw,
            _ => DcqKind::Candidate,
        });
        let (header, _) = seal_homogeneous_block_refs_into(
            self.state.next_group_id,
            0,
            &records,
            self.append_limits,
            &mut self.records_region,
            &mut self.block_bytes,
            runtime_policy,
        )?;
        self.state
            .reserved_end_bytes
            .checked_add(header.block_bytes_total as u64)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))
    }

    pub(in crate::runtime::durability::appender) fn commit_homogeneous_record_refs(
        &mut self,
        records: &[AppendRecordRef<'_>],
        record_seq_start: u64,
        committed_candidate_seq: u64,
        candidate_disposition_seq_next: u64,
        committed_replay_seq_next: u64,
        raw_disposition_seq_next: u64,
    ) -> Result<RuntimeDurabilityCommit> {
        let pending = self.submit_homogeneous_record_refs_async(
            records,
            record_seq_start,
            committed_candidate_seq,
            candidate_disposition_seq_next,
            committed_replay_seq_next,
            raw_disposition_seq_next,
        )?;
        let completion = self.wait_for_commit_group(pending.group_id)?;
        Ok(RuntimeDurabilityCommit {
            committed_group_id: completion.committed_group_id,
            committed_end_bytes: completion.committed_end_bytes,
        })
    }
}
