use super::*;

// Sizing, sealing and sequence reservation must use the same batch extent.
struct RawBatch<'a, B: ?Sized> {
    payloads: &'a B,
    count: usize,
}

impl<B: RawCapturePayloadBatch + ?Sized> RawCapturePayloadBatch for RawBatch<'_, B> {
    fn raw_capture_payload_count(&self) -> usize {
        self.count
    }

    fn raw_capture_payload(&self, index: usize) -> &[u8] {
        self.payloads.raw_capture_payload(index)
    }
}

impl RuntimeDurabilityAppender {
    /// Observe raw-terminal progress for a sibling raw-tier partition.
    pub fn set_raw_disposition_seq_next(&mut self, raw_disposition_seq_next: u64) -> Result<()> {
        if raw_disposition_seq_next < self.state.raw_disposition_seq_next {
            return Err(DcqError::HardStop(
                "raw terminal sequence regressed in runtime durability appender",
            ));
        }
        self.state.raw_disposition_seq_next = raw_disposition_seq_next;
        Ok(())
    }

    /// Seal and durably commit one raw ingress payload.
    pub fn commit_raw_payload(&mut self, payload: &[u8]) -> Result<RuntimeDurabilityCommit> {
        let pending = self.submit_raw_payload_async(payload)?;
        let completion = self.wait_for_commit_group(pending.group_id)?;
        Ok(RuntimeDurabilityCommit {
            committed_group_id: completion.committed_group_id,
            committed_end_bytes: completion.committed_end_bytes,
        })
    }

    /// Seal one raw ingress payload, copy it into the mapped segment, and
    /// submit its CommitMarker barrier without waiting for completion.
    pub fn submit_raw_payload_async(
        &mut self,
        payload: &[u8],
    ) -> Result<RuntimeDurabilityPendingCommit> {
        let batch = SingleRawCapturePayload(payload);
        self.submit_raw_payload_batch_async(&batch)
    }

    /// Seal one or more raw ingress payloads as one homogeneous commit group,
    /// copy it into the mapped segment, and submit its CommitMarker barrier
    /// without waiting for completion.
    pub fn submit_raw_payload_batch_async<B: RawCapturePayloadBatch + ?Sized>(
        &mut self,
        payloads: &B,
    ) -> Result<RuntimeDurabilityPendingCommit> {
        if self.open_raw_block.is_some() {
            return Err(DcqError::FailClosed(
                "raw batch submit cannot run while an incremental raw append unit is open",
            ));
        }
        validate_tier_record_kind(DcqKind::Raw, RecordKind::RawCapture)?;
        let record_count = payloads.raw_capture_payload_count();
        if record_count == 0 {
            return Err(DcqError::FailClosed(
                "raw durability append requires at least one payload",
            ));
        }
        let block_count = u32::try_from(record_count)
            .map_err(|_| DcqError::HardStop("block record_count exceeds u32"))?;
        let next_raw_disposition_seq_next = self
            .submitted_raw_disposition_seq_next
            .checked_add(u64::from(block_count))
            .ok_or(DcqError::HardStop("raw terminal sequence overflow"))?;
        self.submit_raw_capture_payload_batch_async(
            &RawBatch {
                payloads,
                count: record_count,
            },
            self.submitted_raw_disposition_seq_next,
            self.submitted_candidate_seq,
            self.submitted_candidate_disposition_seq_next,
            self.submitted_replay_seq,
            next_raw_disposition_seq_next,
        )
    }

    /// Project sealed raw block bytes and whether the projected write range is
    /// already covered by the mapped-segment pretouch runway.
    #[inline]
    pub fn raw_payload_stage_projection(&self, payload_len: usize) -> Result<(u64, bool)> {
        let (block_bytes, block_end) = self.projected_raw_payload_stage_block(payload_len)?;
        let pretouch_ready = self
            .mapped_segment
            .write_pretouch_runway_ready_for_access(block_end)?;
        Ok((block_bytes, pretouch_ready))
    }

    /// Project a raw append unit after the caller has already computed the
    /// records-region length for the next stage.
    #[inline]
    pub fn raw_records_region_stage_projection(
        &self,
        records_region_len: u64,
    ) -> Result<(u64, bool)> {
        let records_region_len = usize::try_from(records_region_len)
            .map_err(|_| DcqError::HardStop("records region exceeds addressable memory"))?;
        let shape = raw_block_shape(records_region_len, self.append_limits)?;
        let block_write_offset = self
            .open_raw_block
            .as_ref()
            .map(|block| block.write_offset)
            .unwrap_or(self.state.reserved_end_bytes);
        let block_end = block_write_offset
            .checked_add(shape.block_bytes_total as u64)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))?;
        let max_committable_end = self
            .segment_capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        if block_end > max_committable_end {
            return Err(DcqError::ResourceExhausted(
                "incremental raw append unit exceeds segment capacity",
            ));
        }
        let pretouch_ready = self
            .mapped_segment
            .write_pretouch_runway_ready_for_access(block_end)?;
        Ok((shape.block_bytes_total as u64, pretouch_ready))
    }

    /// Project a raw append unit after the caller has already computed the
    /// no-tail-pad block size for the next stage.
    #[inline]
    pub fn raw_records_region_stage_projection_prevalidated(
        &self,
        records_region_len: u64,
        projected_block_bytes: u64,
    ) -> Result<(u64, bool)> {
        if self.append_limits.page_size != 0 {
            return self.raw_records_region_stage_projection(records_region_len);
        }
        if records_region_len == 0 {
            return Err(DcqError::FailClosed(
                "raw append-unit flush requires at least one staged record",
            ));
        }
        if records_region_len > u64::from(self.append_limits.records_bytes_max) {
            return Err(DcqError::HardStop(
                "records region exceeds records_bytes_max",
            ));
        }
        let expected_block_bytes =
            (BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES) as u64 + records_region_len;
        if projected_block_bytes != expected_block_bytes {
            return Err(DcqError::FailClosed(
                "prevalidated raw block projection mismatch",
            ));
        }
        if projected_block_bytes > u64::from(self.append_limits.block_bytes_total_max) {
            return Err(DcqError::HardStop(
                "block_bytes_total exceeds configured max",
            ));
        }
        let block_write_offset = self
            .open_raw_block
            .as_ref()
            .map(|block| block.write_offset)
            .unwrap_or(self.state.reserved_end_bytes);
        let block_end = block_write_offset
            .checked_add(projected_block_bytes)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))?;
        let max_committable_end = self
            .segment_capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        if block_end > max_committable_end {
            return Err(DcqError::ResourceExhausted(
                "incremental raw append unit exceeds segment capacity",
            ));
        }
        let pretouch_ready = self
            .mapped_segment
            .write_pretouch_runway_ready_for_access(block_end)?;
        Ok((projected_block_bytes, pretouch_ready))
    }

    /// Ensure the caller-projected raw append-unit range is resident.
    #[inline]
    pub fn ensure_raw_records_region_stage_pretouched(
        &mut self,
        records_region_len: u64,
    ) -> Result<bool> {
        let records_region_len = usize::try_from(records_region_len)
            .map_err(|_| DcqError::HardStop("records region exceeds addressable memory"))?;
        let shape = raw_block_shape(records_region_len, self.append_limits)?;
        let block_write_offset = self
            .open_raw_block
            .as_ref()
            .map(|block| block.write_offset)
            .unwrap_or(self.state.reserved_end_bytes);
        let block_end = block_write_offset
            .checked_add(shape.block_bytes_total as u64)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))?;
        self.mapped_segment
            .ensure_write_pretouched_for_access(block_end)
    }

    /// Keep the write-prefault runway ahead of the block that would contain one
    /// more raw payload.
    #[inline]
    pub fn maintain_raw_payload_stage_pretouch(&mut self, payload_len: usize) -> Result<bool> {
        let (_, block_end) = match self.projected_raw_payload_stage_block(payload_len) {
            Ok(projected) => projected,
            Err(DcqError::HardStop("records region exceeds records_bytes_max"))
                if self.open_raw_block.is_some() =>
            {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        self.mapped_segment
            .maintain_write_pretouch_runway_for_access(block_end)
    }

    /// Keep the write-prefault runway ahead for the configured maximum raw record.
    #[inline]
    pub fn maintain_raw_max_payload_stage_pretouch(&mut self) -> Result<bool> {
        self.maintain_raw_payload_stage_pretouch(self.append_limits.max_raw_record_bytes as usize)
    }

    /// Return bytes of write-prefault runway ahead of the current raw write cursor.
    #[inline]
    pub fn raw_pretouch_distance_bytes(&self) -> u64 {
        self.mapped_segment
            .pretouch_distance_bytes(self.current_raw_write_access_end_bytes())
    }

    /// Return whether the projected raw payload stage can write without extending
    /// the pretouch runway on the caller's path.
    #[inline]
    pub fn raw_payload_stage_pretouch_ready(&self, payload_len: usize) -> Result<bool> {
        let (_, block_end) = self.projected_raw_payload_stage_block(payload_len)?;
        self.mapped_segment
            .write_pretouch_runway_ready_for_access(block_end)
    }

    /// Ensure the exact projected raw payload stage range is resident.
    ///
    /// Unlike the runway maintainer, this touches only through the immediate
    /// access end. It is used by no-bp direct drains when the next FastQueue
    /// record is already waiting and extending a full max-window runway would
    /// compete with capture progress.
    #[inline]
    pub fn ensure_raw_payload_stage_pretouched(&mut self, payload_len: usize) -> Result<bool> {
        let (_, block_end) = self.projected_raw_payload_stage_block(payload_len)?;
        self.mapped_segment
            .ensure_write_pretouched_for_access(block_end)
    }

    #[inline]
    pub(super) fn projected_raw_payload_stage_block(
        &self,
        payload_len: usize,
    ) -> Result<(u64, u64)> {
        if payload_len > self.append_limits.max_raw_record_bytes as usize {
            return Err(DcqError::HardStop("record payload exceeds configured max"));
        }
        let records_region_len = self
            .open_raw_block
            .as_ref()
            .map(|block| block.records_region_len)
            .unwrap_or(0);
        let next_records_region_len = add_raw_stage_stride_to_records_region_len(
            records_region_len,
            raw_payload_stride(payload_len)?,
        )?;
        let shape = raw_block_shape(next_records_region_len, self.append_limits)?;
        let write_offset = self
            .open_raw_block
            .as_ref()
            .map(|block| block.write_offset)
            .unwrap_or(self.state.reserved_end_bytes);
        let block_end = write_offset
            .checked_add(shape.block_bytes_total as u64)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))?;
        let max_committable_end = self
            .segment_capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        if block_end > max_committable_end {
            return Err(DcqError::ResourceExhausted(
                "incremental raw append unit exceeds segment capacity",
            ));
        }
        Ok((shape.block_bytes_total as u64, block_end))
    }

    #[inline]
    pub(super) fn current_raw_write_access_end_bytes(&self) -> u64 {
        let Some(block) = self.open_raw_block.as_ref() else {
            return self.state.reserved_end_bytes;
        };
        raw_block_shape(block.records_region_len, self.append_limits)
            .ok()
            .and_then(|shape| {
                block
                    .write_offset
                    .checked_add(shape.block_bytes_total as u64)
            })
            .unwrap_or(block.write_offset)
    }
}
