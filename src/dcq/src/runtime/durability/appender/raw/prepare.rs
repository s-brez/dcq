use super::*;

impl RuntimeDurabilityAppender {
    #[inline(always)]
    pub(super) fn prepare_raw_payload_stage(
        &mut self,
        payload_len: usize,
        extend_pretouch: bool,
    ) -> Result<RawStagePlan> {
        self.ensure_local_release_open()?;
        let runtime_policy = self.runtime_raw_append_policy;
        if payload_len > self.append_limits.max_raw_record_bytes as usize {
            return Err(DcqError::HardStop("record payload exceeds configured max"));
        }
        let max_committable_end = self
            .segment_capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        if self.open_raw_block.is_none() {
            crate::failpoints::maybe_fail("CP-017")?;
            self.open_raw_block = Some(RuntimeOpenRawBlock {
                group_id: self.state.next_group_id,
                record_seq_start: self.submitted_raw_disposition_seq_next,
                write_offset: self.state.reserved_end_bytes,
                records_region_len: 0,
                record_count: 0,
                records_region_crc32c: 0,
                used_non_temporal_store: false,
                append_copy_crc_ns: 0,
                submit_started: self.runtime_timing_start(),
            });
        }
        let (
            block_write_offset,
            block_records_region_len,
            previous_crc,
            previous_record_count,
            next_record_count,
        ) = {
            let block = self
                .open_raw_block
                .as_ref()
                .ok_or(DcqError::FailClosed("raw append unit did not open"))?;
            let next_record_count = block
                .record_count
                .checked_add(1)
                .ok_or(DcqError::HardStop("block record_count exceeds u32"))?;
            (
                block.write_offset,
                block.records_region_len,
                block.records_region_crc32c,
                block.record_count,
                next_record_count,
            )
        };
        let stride = raw_payload_stride(payload_len)?;
        let next_records_region_len =
            add_raw_stage_stride_to_records_region_len(block_records_region_len, stride)?;
        let shape = raw_block_shape(next_records_region_len, self.append_limits)?;
        let block_end = block_write_offset
            .checked_add(shape.block_bytes_total as u64)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))?;
        if block_end > max_committable_end {
            if self
                .open_raw_block
                .as_ref()
                .is_some_and(|block| block.record_count == 0)
            {
                self.begin_raw_fill()?;
                self.open_raw_block = None;
            }
            return Err(DcqError::ResourceExhausted(
                "incremental raw append unit exceeds segment capacity",
            ));
        }
        if extend_pretouch {
            self.mapped_segment
                .maintain_write_pretouch_runway_for_access(block_end)?;
        } else if !self
            .mapped_segment
            .write_pretouch_runway_ready_for_access(block_end)?
        {
            return Err(DcqError::ResourceExhausted(
                "raw append pretouch runway unavailable",
            ));
        }

        let record_offset = block_write_offset
            .checked_add(BLOCK_HEADER_BYTES as u64)
            .and_then(|value| value.checked_add(block_records_region_len as u64))
            .ok_or(DcqError::HardStop("raw record write offset overflow"))?;
        let record_end = record_offset
            .checked_add(stride as u64)
            .ok_or(DcqError::HardStop("raw record write range overflow"))?;
        debug_assert!(record_end <= block_end);
        let record_start = usize::try_from(record_offset)
            .map_err(|_| DcqError::HardStop("raw record write offset overflow"))?;
        let record_end_usize = usize::try_from(record_end)
            .map_err(|_| DcqError::HardStop("raw record write range overflow"))?;
        Ok(RawStagePlan {
            runtime_policy,
            previous_crc,
            previous_record_count,
            previous_records_region_len: block_records_region_len,
            next_record_count,
            next_records_region_len,
            projected_block_bytes: shape.block_bytes_total as u64,
            record_start,
            record_end_usize,
            stride,
            copy_started: self.runtime_timing_start(),
        })
    }

    #[inline(always)]
    pub(super) fn prepare_raw_payload_stage_prevalidated(
        &mut self,
        payload_len: usize,
        next_records_region_len: u64,
        projected_block_bytes: u64,
        record_stride_bytes: usize,
    ) -> Result<RawStagePlan> {
        self.ensure_local_release_open()?;
        let runtime_policy = self.runtime_raw_append_policy;
        if payload_len > self.append_limits.max_raw_record_bytes as usize {
            return Err(DcqError::HardStop("record payload exceeds configured max"));
        }
        let max_committable_end = self
            .segment_capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        if self.open_raw_block.is_none() {
            crate::failpoints::maybe_fail("CP-017")?;
            self.open_raw_block = Some(RuntimeOpenRawBlock {
                group_id: self.state.next_group_id,
                record_seq_start: self.submitted_raw_disposition_seq_next,
                write_offset: self.state.reserved_end_bytes,
                records_region_len: 0,
                record_count: 0,
                records_region_crc32c: 0,
                used_non_temporal_store: false,
                append_copy_crc_ns: 0,
                submit_started: self.runtime_timing_start(),
            });
        }
        let (
            block_write_offset,
            block_records_region_len,
            previous_crc,
            previous_record_count,
            next_record_count,
        ) = {
            let block = self
                .open_raw_block
                .as_ref()
                .ok_or(DcqError::FailClosed("raw append unit did not open"))?;
            let next_record_count = block
                .record_count
                .checked_add(1)
                .ok_or(DcqError::HardStop("block record_count exceeds u32"))?;
            (
                block.write_offset,
                block.records_region_len,
                block.records_region_crc32c,
                block.record_count,
                next_record_count,
            )
        };
        let unaligned_stride = crate::constants::DCS_RECORD_HEADER_BYTES
            .checked_add(payload_len)
            .ok_or(DcqError::HardStop("raw ingress record size overflow"))?;
        if record_stride_bytes < unaligned_stride
            || !record_stride_bytes.is_multiple_of(RECORD_ALIGN_BYTES)
            || record_stride_bytes.saturating_sub(unaligned_stride) >= RECORD_ALIGN_BYTES
        {
            return Err(DcqError::FailClosed(
                "prevalidated raw record stride mismatch",
            ));
        }
        let stride = record_stride_bytes;
        let expected_next_records_region_len =
            add_raw_stage_stride_to_records_region_len(block_records_region_len, stride)?;
        let next_records_region_len = usize::try_from(next_records_region_len).map_err(|_| {
            DcqError::HardStop("prevalidated raw records region exceeds addressable memory")
        })?;
        if expected_next_records_region_len != next_records_region_len {
            return Err(DcqError::FailClosed(
                "prevalidated raw records region length mismatch",
            ));
        }
        let block_end = block_write_offset
            .checked_add(projected_block_bytes)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))?;
        if block_end > max_committable_end {
            if self
                .open_raw_block
                .as_ref()
                .is_some_and(|block| block.record_count == 0)
            {
                self.begin_raw_fill()?;
                self.open_raw_block = None;
            }
            return Err(DcqError::ResourceExhausted(
                "incremental raw append unit exceeds segment capacity",
            ));
        }

        let record_offset = block_write_offset
            .checked_add(BLOCK_HEADER_BYTES as u64)
            .and_then(|value| value.checked_add(block_records_region_len as u64))
            .ok_or(DcqError::HardStop("raw record write offset overflow"))?;
        let record_end = record_offset
            .checked_add(stride as u64)
            .ok_or(DcqError::HardStop("raw record write range overflow"))?;
        if record_end > block_end {
            return Err(DcqError::FailClosed(
                "prevalidated raw projected block end precedes record end",
            ));
        }
        debug_assert!(
            self.mapped_segment
                .write_pretouch_runway_ready_for_access(block_end)
                .unwrap_or(false),
            "prevalidated direct raw stage requires a pretouched write range",
        );
        let record_start = usize::try_from(record_offset)
            .map_err(|_| DcqError::HardStop("raw record write offset overflow"))?;
        let record_end_usize = usize::try_from(record_end)
            .map_err(|_| DcqError::HardStop("raw record write range overflow"))?;
        Ok(RawStagePlan {
            runtime_policy,
            previous_crc,
            previous_record_count,
            previous_records_region_len: block_records_region_len,
            next_record_count,
            next_records_region_len,
            projected_block_bytes,
            record_start,
            record_end_usize,
            stride,
            copy_started: self.runtime_timing_start(),
        })
    }

    #[inline(always)]
    pub(super) fn finish_raw_payload_stage(
        &mut self,
        plan: RawStagePlan,
        next_crc: u32,
        used_non_temporal_store: bool,
    ) -> Result<RuntimeRawPayloadStage> {
        let copy_crc_ns = runtime_elapsed_ns(plan.copy_started);
        let block = self
            .open_raw_block
            .as_mut()
            .ok_or(DcqError::FailClosed("raw append unit missing after stage"))?;
        if block.record_count != plan.previous_record_count
            || block.records_region_len != plan.previous_records_region_len
            || block.records_region_crc32c != plan.previous_crc
        {
            return Err(DcqError::FailClosed(
                "raw pending payload stage is stale or out of order",
            ));
        }
        block.record_count = plan.next_record_count;
        block.records_region_len = plan.next_records_region_len;
        block.records_region_crc32c = next_crc;
        if used_non_temporal_store {
            block.used_non_temporal_store = true;
        }
        block.append_copy_crc_ns = block.append_copy_crc_ns.saturating_add(copy_crc_ns);
        Ok(RuntimeRawPayloadStage {
            open_record_count: block.record_count,
            projected_block_bytes: plan.projected_block_bytes,
        })
    }
}
