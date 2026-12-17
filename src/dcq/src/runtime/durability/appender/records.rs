use super::super::*;
use crate::append::TrustedNormalizedDbnPayloadBatch;

const REPLAY_ADMISSION_STACK_BATCH_RECORDS: usize = 16;
const REPLAY_ADMISSION_METADATA_PAYLOAD_BYTES: usize = 32;

pub(super) fn replay_admission_metadata_scratch_capacity(limits: AppendLimits) -> usize {
    let stride = align_up(
        crate::constants::DCS_RECORD_HEADER_BYTES + REPLAY_ADMISSION_METADATA_PAYLOAD_BYTES,
        crate::constants::RECORD_ALIGN_BYTES,
    );
    let records_region_capacity = (limits.records_bytes_max as usize) / stride;
    let block_payload_capacity = (limits.block_bytes_total_max as usize)
        .saturating_sub(BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES)
        / stride;
    records_region_capacity.min(block_payload_capacity)
}

impl RuntimeDurabilityAppender {
    fn committed_candidate_seq_for_control_marker(&self) -> u64 {
        // CommitMarker candidate extent is segment-wide. If an earlier
        // candidate block has been submitted into the segment but its
        // completion has not been observed, any later control marker can only
        // complete behind that block and must match recovery's scan truth.
        self.state
            .committed_candidate_seq
            .max(self.submitted_candidate_seq)
    }

    /// Seal and durably commit one normalized candidate DBN payload.
    pub fn commit_normalized_dbn_payload(
        &mut self,
        payload: &[u8],
    ) -> Result<RuntimeDurabilityCommit> {
        self.commit_normalized_dbn_payload_with_record_count(payload, 1)
    }

    /// Seal and durably commit one or more caller-retained normalized candidate DBN
    /// payloads as a single homogeneous append group.
    pub fn commit_normalized_dbn_payload_batch<B: NormalizedDbnPayloadBatch + ?Sized>(
        &mut self,
        payloads: &B,
    ) -> Result<RuntimeDurabilityCommit> {
        self.commit_normalized_dbn_payload_batch_with_submitter(
            payloads,
            |appender,
             payloads,
             record_seq_start,
             next_candidate_seq,
             candidate_disposition_seq_next,
             committed_replay_seq_next,
             raw_disposition_seq_next| {
                appender.submit_normalized_dbn_payload_batch_async(
                    payloads,
                    record_seq_start,
                    next_candidate_seq,
                    candidate_disposition_seq_next,
                    committed_replay_seq_next,
                    raw_disposition_seq_next,
                )
            },
        )
    }

    /// Seal and submit one or more caller-retained normalized candidate DBN
    /// payloads as the next async append group without waiting for durability
    /// completion.
    ///
    /// The payload bytes are copied into the mapped candidate segment before
    /// this call returns; callers may drop borrowed payload storage after a
    /// successful return. Commit visibility still requires a later
    /// `poll_completed_commits_into`/`wait_for_commit_group` observation.
    pub fn submit_next_normalized_dbn_payload_batch_async<B: NormalizedDbnPayloadBatch + ?Sized>(
        &mut self,
        payloads: &B,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        self.submit_next_normalized_dbn_payload_batch_async_with_submitter(
            payloads,
            |appender,
             payloads,
             record_seq_start,
             next_candidate_seq,
             candidate_disposition_seq_next,
             committed_replay_seq_next,
             raw_disposition_seq_next| {
                appender.submit_normalized_dbn_payload_batch_async(
                    payloads,
                    record_seq_start,
                    next_candidate_seq,
                    candidate_disposition_seq_next,
                    committed_replay_seq_next,
                    raw_disposition_seq_next,
                )
            },
        )
    }

    /// Seal and durably commit one or more validated normalized candidate DBN
    /// payloads, trusting caller-carried metadata for the fused staging write.
    pub fn commit_trusted_normalized_dbn_payload_batch<
        B: TrustedNormalizedDbnPayloadBatch + ?Sized,
    >(
        &mut self,
        payloads: &B,
    ) -> Result<RuntimeDurabilityCommit> {
        self.commit_normalized_dbn_payload_batch_with_submitter(
            payloads,
            |appender,
             payloads,
             record_seq_start,
             next_candidate_seq,
             candidate_disposition_seq_next,
             committed_replay_seq_next,
             raw_disposition_seq_next| {
                appender.submit_trusted_normalized_dbn_payload_batch_async(
                    payloads,
                    record_seq_start,
                    next_candidate_seq,
                    candidate_disposition_seq_next,
                    committed_replay_seq_next,
                    raw_disposition_seq_next,
                )
            },
        )
    }

    /// Seal and submit one or more validated normalized candidate DBN payloads
    /// as the next async append group without waiting for durability
    /// completion.
    ///
    /// This is the borrowed-payload counterpart of
    /// `submit_next_normalized_dbn_payload_batch_async`; caller-provided
    /// metadata is trusted exactly as in
    /// `commit_trusted_normalized_dbn_payload_batch`.
    pub fn submit_next_trusted_normalized_dbn_payload_batch_async<
        B: TrustedNormalizedDbnPayloadBatch + ?Sized,
    >(
        &mut self,
        payloads: &B,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        self.submit_next_normalized_dbn_payload_batch_async_with_submitter(
            payloads,
            |appender,
             payloads,
             record_seq_start,
             next_candidate_seq,
             candidate_disposition_seq_next,
             committed_replay_seq_next,
             raw_disposition_seq_next| {
                appender.submit_trusted_normalized_dbn_payload_batch_async(
                    payloads,
                    record_seq_start,
                    next_candidate_seq,
                    candidate_disposition_seq_next,
                    committed_replay_seq_next,
                    raw_disposition_seq_next,
                )
            },
        )
    }

    /// Seal and submit trusted normalized candidate DBN payloads using the
    /// caller-carried logical record count. This is the hot-path counterpart of
    /// `submit_next_trusted_normalized_dbn_payload_batch_async`; debug builds
    /// rescan the trusted metadata, while release builds rely on the same
    /// upstream-DBN validation contract as the trusted payload batch itself.
    pub fn submit_next_trusted_normalized_dbn_payload_batch_async_with_record_count<
        B: TrustedNormalizedDbnPayloadBatch + ?Sized,
    >(
        &mut self,
        payloads: &B,
        total_record_count: u64,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        validate_tier_record_kind(DcqKind::Candidate, RecordKind::NormalizedDbn)?;
        validate_raw_excluded_from_replay_payload(RecordKind::NormalizedDbn)?;
        let payload_count = payloads.normalized_dbn_payload_count();
        if payload_count == 0 {
            return Err(DcqError::FailClosed(
                "NORMALIZED_DBN async submit requires at least one payload",
            ));
        }
        if total_record_count == 0 {
            return Err(DcqError::FailClosed(
                "NORMALIZED_DBN trusted async submit requires record_count > 0",
            ));
        }
        #[cfg(debug_assertions)]
        {
            let mut observed_record_count = 0u64;
            for index in 0..payload_count {
                let logical_record_count = payloads.normalized_dbn_record_count(index);
                if logical_record_count == 0 {
                    return Err(DcqError::FailClosed(
                        "NORMALIZED_DBN payload requires record_count > 0",
                    ));
                }
                observed_record_count = observed_record_count
                    .checked_add(u64::from(logical_record_count))
                    .ok_or(DcqError::HardStop("candidate record sequence overflow"))?;
            }
            if observed_record_count != total_record_count {
                return Err(DcqError::FailClosed(
                    "NORMALIZED_DBN trusted async submit record_count mismatch",
                ));
            }
        }
        let next_candidate_seq = self
            .submitted_candidate_seq
            .checked_add(total_record_count)
            .ok_or(DcqError::HardStop("candidate record sequence overflow"))?;
        self.submit_trusted_normalized_dbn_payload_batch_async_with_record_count(
            payloads,
            self.submitted_candidate_seq,
            next_candidate_seq,
            self.submitted_candidate_disposition_seq_next,
            self.submitted_replay_seq,
            self.submitted_raw_disposition_seq_next,
            total_record_count,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_normalized_dbn_payload_batch_with_submitter<
        B: NormalizedDbnPayloadBatch + ?Sized,
        F,
    >(
        &mut self,
        payloads: &B,
        submit: F,
    ) -> Result<RuntimeDurabilityCommit>
    where
        F: FnOnce(&mut Self, &B, u64, u64, u64, u64, u64) -> Result<RuntimeDurabilityPendingCommit>,
    {
        validate_tier_record_kind(DcqKind::Candidate, RecordKind::NormalizedDbn)?;
        validate_raw_excluded_from_replay_payload(RecordKind::NormalizedDbn)?;
        let record_count = payloads.normalized_dbn_payload_count();
        if record_count == 0 {
            return Err(DcqError::FailClosed(
                "NORMALIZED_DBN commit requires at least one payload",
            ));
        }
        let mut total_record_count = 0u64;
        for index in 0..record_count {
            let logical_record_count = payloads.normalized_dbn_record_count(index);
            if logical_record_count == 0 {
                return Err(DcqError::FailClosed(
                    "NORMALIZED_DBN payload requires record_count > 0",
                ));
            }
            total_record_count = total_record_count
                .checked_add(u64::from(logical_record_count))
                .ok_or(DcqError::HardStop("candidate record sequence overflow"))?;
        }
        let next_candidate_seq = self
            .state
            .committed_candidate_seq
            .checked_add(total_record_count)
            .ok_or(DcqError::HardStop("candidate record sequence overflow"))?;
        let record_seq_start = self.state.committed_candidate_seq;
        let candidate_disposition_seq_next = self.state.candidate_disposition_seq_next;
        let committed_replay_seq_next = self.state.committed_replay_seq_next;
        let raw_disposition_seq_next = self.state.raw_disposition_seq_next;
        let pending = submit(
            self,
            payloads,
            record_seq_start,
            next_candidate_seq,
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

    #[allow(clippy::too_many_arguments)]
    fn submit_next_normalized_dbn_payload_batch_async_with_submitter<
        B: NormalizedDbnPayloadBatch + ?Sized,
        F,
    >(
        &mut self,
        payloads: &B,
        submit: F,
    ) -> Result<RuntimeDurabilityPendingCommit>
    where
        F: FnOnce(&mut Self, &B, u64, u64, u64, u64, u64) -> Result<RuntimeDurabilityPendingCommit>,
    {
        validate_tier_record_kind(DcqKind::Candidate, RecordKind::NormalizedDbn)?;
        validate_raw_excluded_from_replay_payload(RecordKind::NormalizedDbn)?;
        let record_count = payloads.normalized_dbn_payload_count();
        if record_count == 0 {
            return Err(DcqError::FailClosed(
                "NORMALIZED_DBN async submit requires at least one payload",
            ));
        }
        let mut total_record_count = 0u64;
        for index in 0..record_count {
            let logical_record_count = payloads.normalized_dbn_record_count(index);
            if logical_record_count == 0 {
                return Err(DcqError::FailClosed(
                    "NORMALIZED_DBN payload requires record_count > 0",
                ));
            }
            total_record_count = total_record_count
                .checked_add(u64::from(logical_record_count))
                .ok_or(DcqError::HardStop("candidate record sequence overflow"))?;
        }
        let next_candidate_seq = self
            .submitted_candidate_seq
            .checked_add(total_record_count)
            .ok_or(DcqError::HardStop("candidate record sequence overflow"))?;
        submit(
            self,
            payloads,
            self.submitted_candidate_seq,
            next_candidate_seq,
            self.submitted_candidate_disposition_seq_next,
            self.submitted_replay_seq,
            self.submitted_raw_disposition_seq_next,
        )
    }

    /// Seal and durably commit one or more borrowed normalized candidate DBN payloads
    /// as a single homogeneous append group.
    pub fn commit_normalized_dbn_record_refs(
        &mut self,
        records: &[AppendRecordRef<'_>],
    ) -> Result<RuntimeDurabilityCommit> {
        validate_tier_record_kind(DcqKind::Candidate, RecordKind::NormalizedDbn)?;
        validate_raw_excluded_from_replay_payload(RecordKind::NormalizedDbn)?;
        let Some(_) = records.first() else {
            return Err(DcqError::FailClosed(
                "NORMALIZED_DBN commit requires at least one payload",
            ));
        };
        let mut total_record_count = 0u64;
        for record in records {
            if record.kind != RecordKind::NormalizedDbn {
                return Err(DcqError::FailClosed(
                    "NORMALIZED_DBN commit requires normalized candidate DBN records only",
                ));
            }
            let metadata = record.metadata.ok_or(DcqError::FailClosed(
                "NORMALIZED_DBN append requires record_count metadata",
            ))?;
            if metadata.record_count == 0 {
                return Err(DcqError::FailClosed(
                    "NORMALIZED_DBN payload requires record_count > 0",
                ));
            }
            total_record_count = total_record_count
                .checked_add(u64::from(metadata.record_count))
                .ok_or(DcqError::HardStop("candidate record sequence overflow"))?;
        }
        let next_candidate_seq = self
            .state
            .committed_candidate_seq
            .checked_add(total_record_count)
            .ok_or(DcqError::HardStop("candidate record sequence overflow"))?;
        self.commit_homogeneous_record_refs(
            records,
            self.state.committed_candidate_seq,
            next_candidate_seq,
            self.state.candidate_disposition_seq_next,
            self.state.committed_replay_seq_next,
            self.state.raw_disposition_seq_next,
        )
    }

    /// Seal and durably commit one normalized candidate DBN payload with explicit logical record count.
    pub fn commit_normalized_dbn_payload_with_record_count(
        &mut self,
        payload: &[u8],
        record_count: u32,
    ) -> Result<RuntimeDurabilityCommit> {
        let record = AppendRecordRef {
            kind: RecordKind::NormalizedDbn,
            payload,
            metadata: Some(crate::append::AppendRecordMetadata {
                record_count,
                ..crate::append::AppendRecordMetadata::default()
            }),
        };
        self.commit_normalized_dbn_record_refs(std::slice::from_ref(&record))
    }

    /// Seal and durably commit one quarantine payload.
    pub fn commit_quarantine_payload(
        &mut self,
        record_kind: RecordKind,
        payload: &[u8],
    ) -> Result<RuntimeDurabilityCommit> {
        validate_tier_record_kind(DcqKind::Quarantine, record_kind)?;
        let record_seq_start = self.state.committed_candidate_seq;
        let committed_quarantine_record_seq = record_seq_start
            .checked_add(1)
            .ok_or(DcqError::HardStop("quarantine record sequence overflow"))?;
        let record = AppendRecordRef {
            kind: record_kind,
            payload,
            metadata: None,
        };
        self.commit_homogeneous_record_refs(
            std::slice::from_ref(&record),
            record_seq_start,
            committed_quarantine_record_seq,
            self.state.candidate_disposition_seq_next,
            self.state.committed_replay_seq_next,
            self.state.raw_disposition_seq_next,
        )
    }

    /// Seal and durably commit replay_admission metadata emitted by the coalescer.
    pub fn commit_replay_admission_metadata(
        &mut self,
        emitted: &[ReplayAdmissionMetadata],
    ) -> Result<()> {
        if emitted.is_empty() {
            return Err(DcqError::FailClosed(
                "replay_admission durability commit requires emitted metadata",
            ));
        }
        for metadata in emitted {
            match metadata {
                ReplayAdmissionMetadata::Admit(range) => {
                    if range.candidate_seq_end <= range.candidate_seq_begin {
                        return Err(DcqError::InvalidFormat(
                            "replay_admit_range",
                            "end must be greater than begin",
                        ));
                    }
                    if range.candidate_seq_begin != self.state.candidate_disposition_seq_next {
                        return Err(DcqError::HardStop(
                            "REPLAY_ADMIT_RANGE candidate sequence is non-contiguous",
                        ));
                    }
                    if range.candidate_seq_end > self.state.committed_candidate_seq {
                        return Err(DcqError::HardStop(
                            "REPLAY_ADMIT_RANGE range exceeds committed NORMALIZED_DBN extent",
                        ));
                    }
                    let record_count_u64 = range
                        .candidate_seq_end
                        .saturating_sub(range.candidate_seq_begin);
                    let record_count = u32::try_from(record_count_u64).map_err(|_| {
                        DcqError::HardStop("REPLAY_ADMIT_RANGE record_count exceeds u32")
                    })?;
                    let payload = Self::encode_replay_admit_payload(
                        self.state.candidate_disposition_seq_next,
                        record_count,
                        self.state.committed_replay_seq_next,
                    );
                    let next_candidate_disposition_seq_next = range.candidate_seq_end;
                    let next_replay_seq = self
                        .state
                        .committed_replay_seq_next
                        .checked_add(record_count_u64)
                        .ok_or(DcqError::HardStop(
                            "REPLAY_ADMIT_RANGE replay sequence overflow",
                        ))?;
                    let record = AppendRecordRef {
                        kind: RecordKind::ReplayAdmitRange,
                        payload: &payload,
                        metadata: None,
                    };
                    let committed_candidate_seq_at_marker =
                        self.committed_candidate_seq_for_control_marker();
                    self.commit_homogeneous_record_refs(
                        std::slice::from_ref(&record),
                        0,
                        committed_candidate_seq_at_marker,
                        next_candidate_disposition_seq_next,
                        next_replay_seq,
                        self.state.raw_disposition_seq_next,
                    )?;
                }
                ReplayAdmissionMetadata::Exclude(range) => {
                    if range.candidate_seq_end <= range.candidate_seq_begin {
                        return Err(DcqError::InvalidFormat(
                            "replay_exclude_range",
                            "end must be greater than begin",
                        ));
                    }
                    if range.candidate_seq_begin != self.state.candidate_disposition_seq_next {
                        return Err(DcqError::HardStop(
                            "REPLAY_EXCLUDE_RANGE candidate sequence is non-contiguous",
                        ));
                    }
                    if range.candidate_seq_end > self.state.committed_candidate_seq {
                        return Err(DcqError::HardStop(
                            "REPLAY_EXCLUDE_RANGE range exceeds committed NORMALIZED_DBN extent",
                        ));
                    }
                    let record_count_u64 = range
                        .candidate_seq_end
                        .saturating_sub(range.candidate_seq_begin);
                    let record_count = u32::try_from(record_count_u64).map_err(|_| {
                        DcqError::HardStop("REPLAY_EXCLUDE_RANGE record_count exceeds u32")
                    })?;
                    let payload = Self::encode_drop_payload(
                        self.state.candidate_disposition_seq_next,
                        record_count,
                    );
                    let record = AppendRecordRef {
                        kind: RecordKind::ReplayExcludeRange,
                        payload: &payload,
                        metadata: None,
                    };
                    let committed_candidate_seq_at_marker =
                        self.committed_candidate_seq_for_control_marker();
                    self.commit_homogeneous_record_refs(
                        std::slice::from_ref(&record),
                        0,
                        committed_candidate_seq_at_marker,
                        range.candidate_seq_end,
                        self.state.committed_replay_seq_next,
                        self.state.raw_disposition_seq_next,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Seal and submit one replay_admission metadata record without waiting
    /// for durability completion.
    pub fn submit_next_replay_admission_metadata_async(
        &mut self,
        metadata: &ReplayAdmissionMetadata,
        raw_disposition_seq_next: u64,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        match metadata {
            ReplayAdmissionMetadata::Admit(range) => {
                validate_tier_record_kind(DcqKind::Candidate, RecordKind::ReplayAdmitRange)?;
                if range.candidate_seq_end <= range.candidate_seq_begin {
                    return Err(DcqError::InvalidFormat(
                        "replay_admit_range",
                        "end must be greater than begin",
                    ));
                }
                if range.candidate_seq_begin != self.submitted_candidate_disposition_seq_next {
                    return Err(DcqError::HardStop(
                        "REPLAY_ADMIT_RANGE candidate sequence is non-contiguous",
                    ));
                }
                if range.candidate_seq_end > self.state.committed_candidate_seq {
                    return Err(DcqError::HardStop(
                        "REPLAY_ADMIT_RANGE range exceeds committed NORMALIZED_DBN extent",
                    ));
                }
                let record_count_u64 = range
                    .candidate_seq_end
                    .saturating_sub(range.candidate_seq_begin);
                let record_count = u32::try_from(record_count_u64).map_err(|_| {
                    DcqError::HardStop("REPLAY_ADMIT_RANGE record_count exceeds u32")
                })?;
                let payload = Self::encode_replay_admit_payload(
                    self.submitted_candidate_disposition_seq_next,
                    record_count,
                    self.submitted_replay_seq,
                );
                let next_replay_seq = self
                    .submitted_replay_seq
                    .checked_add(record_count_u64)
                    .ok_or(DcqError::HardStop(
                        "REPLAY_ADMIT_RANGE replay sequence overflow",
                    ))?;
                let record = AppendRecordRef {
                    kind: RecordKind::ReplayAdmitRange,
                    payload: &payload,
                    metadata: None,
                };
                let committed_candidate_seq_at_marker =
                    self.committed_candidate_seq_for_control_marker();
                self.submit_homogeneous_record_refs_async(
                    std::slice::from_ref(&record),
                    0,
                    committed_candidate_seq_at_marker,
                    range.candidate_seq_end,
                    next_replay_seq,
                    raw_disposition_seq_next,
                )
            }
            ReplayAdmissionMetadata::Exclude(range) => {
                validate_tier_record_kind(DcqKind::Candidate, RecordKind::ReplayExcludeRange)?;
                if range.candidate_seq_end <= range.candidate_seq_begin {
                    return Err(DcqError::InvalidFormat(
                        "replay_exclude_range",
                        "end must be greater than begin",
                    ));
                }
                if range.candidate_seq_begin != self.submitted_candidate_disposition_seq_next {
                    return Err(DcqError::HardStop(
                        "REPLAY_EXCLUDE_RANGE candidate sequence is non-contiguous",
                    ));
                }
                if range.candidate_seq_end > self.state.committed_candidate_seq {
                    return Err(DcqError::HardStop(
                        "REPLAY_EXCLUDE_RANGE range exceeds committed NORMALIZED_DBN extent",
                    ));
                }
                let record_count_u64 = range
                    .candidate_seq_end
                    .saturating_sub(range.candidate_seq_begin);
                let record_count = u32::try_from(record_count_u64).map_err(|_| {
                    DcqError::HardStop("REPLAY_EXCLUDE_RANGE record_count exceeds u32")
                })?;
                let payload = Self::encode_drop_payload(
                    self.submitted_candidate_disposition_seq_next,
                    record_count,
                );
                let record = AppendRecordRef {
                    kind: RecordKind::ReplayExcludeRange,
                    payload: &payload,
                    metadata: None,
                };
                let committed_candidate_seq_at_marker =
                    self.committed_candidate_seq_for_control_marker();
                self.submit_homogeneous_record_refs_async(
                    std::slice::from_ref(&record),
                    0,
                    committed_candidate_seq_at_marker,
                    range.candidate_seq_end,
                    self.submitted_replay_seq,
                    raw_disposition_seq_next,
                )
            }
        }
    }

    /// Seal and submit one homogeneous replay_admission metadata block without
    /// waiting for durability completion.
    pub fn submit_replay_admission_metadata_batch_async(
        &mut self,
        emitted: &[ReplayAdmissionMetadata],
        raw_disposition_seq_next: u64,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        let Some(first) = emitted.first() else {
            return Err(DcqError::FailClosed(
                "replay_admission async batch requires emitted metadata",
            ));
        };
        let record_kind = match first {
            ReplayAdmissionMetadata::Admit(_) => {
                validate_tier_record_kind(DcqKind::Candidate, RecordKind::ReplayAdmitRange)?;
                RecordKind::ReplayAdmitRange
            }
            ReplayAdmissionMetadata::Exclude(_) => {
                validate_tier_record_kind(DcqKind::Candidate, RecordKind::ReplayExcludeRange)?;
                RecordKind::ReplayExcludeRange
            }
        };
        let committed_candidate_seq = self.state.committed_candidate_seq;
        let mut candidate_disposition_seq_next = self.submitted_candidate_disposition_seq_next;
        let mut replay_seq_next = self.submitted_replay_seq;
        let mut encode_metadata =
            |metadata: &ReplayAdmissionMetadata| -> Result<[u8; 32]> {
                match (record_kind, metadata) {
                    (RecordKind::ReplayAdmitRange, ReplayAdmissionMetadata::Admit(range)) => {
                        if range.candidate_seq_end <= range.candidate_seq_begin {
                            return Err(DcqError::InvalidFormat(
                                "replay_admit_range",
                                "end must be greater than begin",
                            ));
                        }
                        if range.candidate_seq_begin != candidate_disposition_seq_next {
                            return Err(DcqError::HardStop(
                                "REPLAY_ADMIT_RANGE candidate sequence is non-contiguous",
                            ));
                        }
                        if range.candidate_seq_end > committed_candidate_seq {
                            return Err(DcqError::HardStop(
                                "REPLAY_ADMIT_RANGE range exceeds committed NORMALIZED_DBN extent",
                            ));
                        }
                        let record_count_u64 = range
                            .candidate_seq_end
                            .saturating_sub(range.candidate_seq_begin);
                        let record_count = u32::try_from(record_count_u64).map_err(|_| {
                            DcqError::HardStop("REPLAY_ADMIT_RANGE record_count exceeds u32")
                        })?;
                        let payload = Self::encode_replay_admit_payload(
                            candidate_disposition_seq_next,
                            record_count,
                            replay_seq_next,
                        );
                        candidate_disposition_seq_next = range.candidate_seq_end;
                        replay_seq_next = replay_seq_next.checked_add(record_count_u64).ok_or(
                            DcqError::HardStop("REPLAY_ADMIT_RANGE replay sequence overflow"),
                        )?;
                        Ok(payload)
                    }
                    (RecordKind::ReplayExcludeRange, ReplayAdmissionMetadata::Exclude(range)) => {
                        if range.candidate_seq_end <= range.candidate_seq_begin {
                            return Err(DcqError::InvalidFormat(
                                "replay_exclude_range",
                                "end must be greater than begin",
                            ));
                        }
                        if range.candidate_seq_begin != candidate_disposition_seq_next {
                            return Err(DcqError::HardStop(
                                "REPLAY_EXCLUDE_RANGE candidate sequence is non-contiguous",
                            ));
                        }
                        if range.candidate_seq_end > committed_candidate_seq {
                            return Err(DcqError::HardStop(
                            "REPLAY_EXCLUDE_RANGE range exceeds committed NORMALIZED_DBN extent",
                        ));
                        }
                        let record_count_u64 = range
                            .candidate_seq_end
                            .saturating_sub(range.candidate_seq_begin);
                        let record_count = u32::try_from(record_count_u64).map_err(|_| {
                            DcqError::HardStop("REPLAY_EXCLUDE_RANGE record_count exceeds u32")
                        })?;
                        let payload =
                            Self::encode_drop_payload(candidate_disposition_seq_next, record_count);
                        candidate_disposition_seq_next = range.candidate_seq_end;
                        Ok(payload)
                    }
                    _ => Err(DcqError::FailClosed(
                        "replay_admission async batch must be homogeneous",
                    )),
                }
            };
        if emitted.len() <= REPLAY_ADMISSION_STACK_BATCH_RECORDS {
            let mut payloads = [[0u8; 32]; REPLAY_ADMISSION_STACK_BATCH_RECORDS];
            for (index, metadata) in emitted.iter().enumerate() {
                payloads[index] = encode_metadata(metadata)?;
            }
            let mut records = [AppendRecordRef {
                kind: record_kind,
                payload: &[],
                metadata: None,
            }; REPLAY_ADMISSION_STACK_BATCH_RECORDS];
            for index in 0..emitted.len() {
                records[index] = AppendRecordRef {
                    kind: record_kind,
                    payload: &payloads[index],
                    metadata: None,
                };
            }
            let committed_candidate_seq_at_marker =
                self.committed_candidate_seq_for_control_marker();
            return self.submit_homogeneous_record_refs_async(
                &records[..emitted.len()],
                0,
                committed_candidate_seq_at_marker,
                candidate_disposition_seq_next,
                replay_seq_next,
                raw_disposition_seq_next,
            );
        }
        let mut payloads = std::mem::take(&mut self.replay_admission_payloads);
        let result = if emitted.len() > payloads.capacity() {
            Err(DcqError::ResourceExhausted(
                "REPLAY_ADMISSION_METADATA_BATCH_SCRATCH_STARVED: replay_admission metadata payload scratch would grow",
            ))
        } else {
            payloads.clear();
            let mut encode_result = Ok(());
            for metadata in emitted {
                match encode_metadata(metadata) {
                    Ok(payload) => payloads.push(payload),
                    Err(error) => {
                        encode_result = Err(error);
                        break;
                    }
                }
            }
            encode_result.and_then(|()| {
                let committed_candidate_seq_at_marker =
                    self.committed_candidate_seq_for_control_marker();
                self.submit_homogeneous_fixed32_payload_batch_async(
                    record_kind,
                    payloads.as_slice(),
                    0,
                    committed_candidate_seq_at_marker,
                    candidate_disposition_seq_next,
                    replay_seq_next,
                    raw_disposition_seq_next,
                )
            })
        };
        payloads.clear();
        self.replay_admission_payloads = payloads;
        result
    }

    /// Seal and durably commit one replay index checkpoint record.
    pub fn commit_replay_index_checkpoint(&mut self) -> Result<RuntimeDurabilityCommit> {
        validate_tier_record_kind(DcqKind::Candidate, RecordKind::ReplayIndexCheckpoint)?;
        let provisional_payload = Self::encode_replay_index_checkpoint_payload(
            self.state.candidate_disposition_seq_next,
            self.state.committed_replay_seq_next,
            self.state.next_group_id,
            0,
        );
        let committed_end_target = self.predict_committed_end_bytes(
            RecordKind::ReplayIndexCheckpoint,
            &provisional_payload,
            None,
        )?;
        let payload = Self::encode_replay_index_checkpoint_payload(
            self.state.candidate_disposition_seq_next,
            self.state.committed_replay_seq_next,
            self.state.next_group_id,
            committed_end_target,
        );
        let record = AppendRecordRef {
            kind: RecordKind::ReplayIndexCheckpoint,
            payload: &payload,
            metadata: None,
        };
        self.commit_homogeneous_record_refs(
            std::slice::from_ref(&record),
            0,
            self.state.committed_candidate_seq,
            self.state.candidate_disposition_seq_next,
            self.state.committed_replay_seq_next,
            self.state.raw_disposition_seq_next,
        )
    }

    /// Seal and submit one replay index checkpoint record without waiting for
    /// durability completion.
    pub fn submit_next_replay_index_checkpoint_async(
        &mut self,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        validate_tier_record_kind(DcqKind::Candidate, RecordKind::ReplayIndexCheckpoint)?;
        let provisional_payload = Self::encode_replay_index_checkpoint_payload(
            self.submitted_candidate_disposition_seq_next,
            self.submitted_replay_seq,
            self.state.next_group_id,
            0,
        );
        let committed_end_target = self.predict_submitted_end_bytes(
            RecordKind::ReplayIndexCheckpoint,
            &provisional_payload,
            None,
        )?;
        let payload = Self::encode_replay_index_checkpoint_payload(
            self.submitted_candidate_disposition_seq_next,
            self.submitted_replay_seq,
            self.state.next_group_id,
            committed_end_target,
        );
        let record = AppendRecordRef {
            kind: RecordKind::ReplayIndexCheckpoint,
            payload: &payload,
            metadata: None,
        };
        self.submit_homogeneous_record_refs_async(
            std::slice::from_ref(&record),
            0,
            self.submitted_candidate_seq,
            self.submitted_candidate_disposition_seq_next,
            self.submitted_replay_seq,
            self.submitted_raw_disposition_seq_next,
        )
    }
}
