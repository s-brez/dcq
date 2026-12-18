use super::*;

impl RuntimeDurabilityAppender {
    // Invalidate older tokens before touching mapped bytes. A failed callback
    // can already have overwritten part of a previous fill.
    #[inline]
    pub(super) fn begin_raw_fill(&mut self) -> Result<()> {
        self.raw_fill_revision = self
            .raw_fill_revision
            .checked_add(1)
            // Reserve MAX so the final accepted fill can still be sealed.
            .filter(|&revision| revision != u64::MAX)
            .ok_or(DcqError::HardStop("raw fill revision exhausted"))?;
        Ok(())
    }

    /// Stage one raw ingress payload directly into the active mapped segment.
    ///
    /// This is the no-bp FQ->raw DCQ staging boundary: the caller may release
    /// the upstream volatile slot after this returns, while crash-recoverable
    /// capture still depends on the later async CommitMarker barrier.
    #[allow(unsafe_code)]
    pub fn stage_raw_payload_into_open_block(
        &mut self,
        payload: &[u8],
    ) -> Result<RuntimeRawPayloadStage> {
        let plan = self.prepare_raw_payload_stage(payload.len(), true)?;
        let use_streaming_store = plan.runtime_policy.raw_streaming_store_cutoff_bytes > 0
            && (payload.len() as u32) >= plan.runtime_policy.raw_streaming_store_cutoff_bytes;
        let crc32c_append = self.runtime_crc32c_append_dispatch();
        #[cfg(target_os = "linux")]
        let mut device_fill = self.provisional_mapped_write(self.state.next_group_id)?;
        self.begin_raw_fill()?;
        let record_write = {
            // SAFETY: prepare_raw_payload_stage checked arithmetic overflow,
            // bounded this record by the validated block end, and verified the
            // raw block write offsets are inside the append-data region.
            let slot = unsafe {
                self.mapped_segment
                    .tail_window_mut_prevalidated(plan.record_start, plan.record_end_usize)
            };
            write_framed_record_fused_crc32c(
                plan.previous_crc,
                slot,
                payload,
                plan.stride,
                use_streaming_store,
                plan.runtime_policy,
                crc32c_append,
            )?
        };
        crate::failpoints::maybe_fail("CP-008")?;
        let staged = self.finish_raw_payload_stage(
            plan,
            record_write.crc32c,
            record_write.used_non_temporal_store,
        )?;
        #[cfg(target_os = "linux")]
        if let Some(fill) = &mut device_fill {
            fill.accept();
        }
        Ok(staged)
    }

    /// Stage one raw ingress payload by filling the mapped record payload span.
    ///
    /// DCQ advances open-block metadata only after `fill_payload` succeeds and
    /// the staged record CRC has been computed. If the fill callback returns an
    /// error, bytes already written by the callback remain unreachable volatile
    /// tail bytes and are not covered by any later CommitMarker unless a future
    /// successful stage overwrites and commits that range.
    pub fn stage_raw_payload_into_open_block_with<E>(
        &mut self,
        payload_len: usize,
        fill_payload: impl FnOnce(&mut [u8]) -> std::result::Result<(), E>,
    ) -> std::result::Result<RuntimeRawPayloadStage, RuntimeRawPayloadStageFillError<E>> {
        self.stage_raw_payload_into_open_block_with_mode(payload_len, fill_payload, true)
    }

    /// Stage one raw ingress payload only if the projected write range is already
    /// pretouched. This keeps direct FastQueue drain from extending residency
    /// while a volatile frame is waiting to be copied and released.
    pub fn stage_raw_payload_into_open_block_with_pretouched<E>(
        &mut self,
        payload_len: usize,
        fill_payload: impl FnOnce(&mut [u8]) -> std::result::Result<(), E>,
    ) -> std::result::Result<RuntimeRawPayloadStage, RuntimeRawPayloadStageFillError<E>> {
        self.stage_raw_payload_into_open_block_with_mode(payload_len, fill_payload, false)
    }

    /// Stage one raw ingress payload by copying bytes and extending CRC in the
    /// same source pass.
    pub fn stage_raw_payload_into_open_block_with_crc<E>(
        &mut self,
        payload_len: usize,
        copy_payload_crc: impl FnOnce(&mut RuntimeRawPayloadWriter<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<RuntimeRawPayloadStage, RuntimeRawPayloadStageFillError<E>> {
        self.stage_raw_payload_into_open_block_with_crc_mode(payload_len, copy_payload_crc, true)
    }

    /// Stage one raw ingress payload with an already-pretouched write range by
    /// copying bytes and extending CRC in the same source pass.
    pub fn stage_raw_payload_into_open_block_with_pretouched_crc<E>(
        &mut self,
        payload_len: usize,
        copy_payload_crc: impl FnOnce(&mut RuntimeRawPayloadWriter<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<RuntimeRawPayloadStage, RuntimeRawPayloadStageFillError<E>> {
        self.stage_raw_payload_into_open_block_with_crc_mode(payload_len, copy_payload_crc, false)
    }

    /// Stage one raw ingress payload after the caller has already projected the
    /// resulting block size and confirmed the write range is pretouched.
    #[inline(always)]
    pub fn stage_raw_payload_into_open_block_with_prevalidated_crc<E>(
        &mut self,
        payload_len: usize,
        next_records_region_len: u64,
        projected_block_bytes: u64,
        record_stride_bytes: usize,
        copy_payload_crc: impl FnOnce(&mut RuntimeRawPayloadWriter<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<RuntimeRawPayloadStage, RuntimeRawPayloadStageFillError<E>> {
        let plan = self
            .prepare_raw_payload_stage_prevalidated(
                payload_len,
                next_records_region_len,
                projected_block_bytes,
                record_stride_bytes,
            )
            .map_err(RuntimeRawPayloadStageFillError::Stage)?;
        self.stage_raw_payload_into_open_block_with_crc_plan(payload_len, copy_payload_crc, plan)
    }

    /// Copy one prevalidated raw payload into the mapped open block and compute
    /// the resulting block CRC without making the staged record visible in open
    /// block metadata yet.
    ///
    /// This split form is for FastQueue no-bp handoff: callers can perform the
    /// FastQueue post-copy overwrite check after the bytes are copied but before
    /// DCQ accepts the raw stage metadata.
    #[inline(always)]
    pub fn prepare_raw_payload_into_open_block_with_prevalidated_crc<E>(
        &mut self,
        payload_len: usize,
        next_records_region_len: u64,
        projected_block_bytes: u64,
        record_stride_bytes: usize,
        copy_payload_crc: impl FnOnce(&mut RuntimeRawPayloadWriter<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<RuntimeRawPayloadPendingStage, RuntimeRawPayloadStageFillError<E>>
    {
        let plan = self
            .prepare_raw_payload_stage_prevalidated(
                payload_len,
                next_records_region_len,
                projected_block_bytes,
                record_stride_bytes,
            )
            .map_err(RuntimeRawPayloadStageFillError::Stage)?;
        self.prepare_raw_payload_pending_stage_with_crc_plan(payload_len, copy_payload_crc, plan)
    }

    /// Accept the latest fill from this writer into open-block metadata.
    /// Starting another fill or sealing the block invalidates the token,
    /// even if the write subsequently fails.
    #[inline(always)]
    pub fn finish_raw_payload_pending_stage(
        &mut self,
        pending: RuntimeRawPayloadPendingStage,
    ) -> Result<RuntimeRawPayloadStage> {
        self.ensure_local_release_open()?;
        crate::failpoints::maybe_fail("CP-008")?;
        #[cfg(target_os = "linux")]
        let mut device_fill = pending.device_fill;
        #[cfg(target_os = "linux")]
        if device_fill.as_ref().is_some_and(|fill| {
            !fill.matches(
                self.mapped_segment.writes.as_ref(),
                self.state.next_group_id,
            )
        }) || device_fill.is_some() != self.mapped_segment.writes.is_some()
        {
            return Err(DcqError::FailClosed(
                "pending raw fill differs from its partition or segment",
            ));
        }
        if pending.writer_id != self.raw_writer_id
            || pending.fill_revision != self.raw_fill_revision
        {
            return Err(DcqError::FailClosed(
                "raw pending payload stage is stale or out of order",
            ));
        }
        let staged = self.finish_raw_payload_stage(
            pending.plan,
            pending.next_crc,
            pending.used_non_temporal_store,
        )?;
        #[cfg(target_os = "linux")]
        if let Some(fill) = &mut device_fill {
            fill.accept();
        }
        Ok(staged)
    }

    pub(super) fn stage_raw_payload_into_open_block_with_mode<E>(
        &mut self,
        payload_len: usize,
        fill_payload: impl FnOnce(&mut [u8]) -> std::result::Result<(), E>,
        extend_pretouch: bool,
    ) -> std::result::Result<RuntimeRawPayloadStage, RuntimeRawPayloadStageFillError<E>> {
        if self.append_limits.require_single_pass_crc32c {
            return Err(DcqError::FailClosed(
                "single-pass raw append requires fused payload copy+CRC staging",
            )
            .into());
        }
        self.stage_raw_payload_into_open_block_with_crc_mode(
            payload_len,
            |writer| writer.fill_next_with(payload_len, fill_payload),
            extend_pretouch,
        )
        .map_err(|error| match error {
            RuntimeRawPayloadStageFillError::Stage(error) => {
                RuntimeRawPayloadStageFillError::Stage(error)
            }
            RuntimeRawPayloadStageFillError::Fill(RuntimeRawPayloadWriterError::Stage(error)) => {
                RuntimeRawPayloadStageFillError::Stage(error)
            }
            RuntimeRawPayloadStageFillError::Fill(RuntimeRawPayloadWriterError::Fill(error)) => {
                RuntimeRawPayloadStageFillError::Fill(error)
            }
        })
    }

    #[allow(unsafe_code)]
    pub(super) fn stage_raw_payload_into_open_block_with_crc_mode<E>(
        &mut self,
        payload_len: usize,
        copy_payload_crc: impl FnOnce(&mut RuntimeRawPayloadWriter<'_>) -> std::result::Result<(), E>,
        extend_pretouch: bool,
    ) -> std::result::Result<RuntimeRawPayloadStage, RuntimeRawPayloadStageFillError<E>> {
        let plan = self.prepare_raw_payload_stage(payload_len, extend_pretouch)?;
        self.stage_raw_payload_into_open_block_with_crc_plan(payload_len, copy_payload_crc, plan)
    }

    #[allow(unsafe_code)]
    pub(super) fn stage_raw_payload_into_open_block_with_crc_plan<E>(
        &mut self,
        payload_len: usize,
        copy_payload_crc: impl FnOnce(&mut RuntimeRawPayloadWriter<'_>) -> std::result::Result<(), E>,
        plan: RawStagePlan,
    ) -> std::result::Result<RuntimeRawPayloadStage, RuntimeRawPayloadStageFillError<E>> {
        let pending = self.prepare_raw_payload_pending_stage_with_crc_plan(
            payload_len,
            copy_payload_crc,
            plan,
        )?;
        self.finish_raw_payload_pending_stage(pending)
            .map_err(RuntimeRawPayloadStageFillError::Stage)
    }

    #[allow(unsafe_code)]
    pub(super) fn prepare_raw_payload_pending_stage_with_crc_plan<E>(
        &mut self,
        payload_len: usize,
        copy_payload_crc: impl FnOnce(&mut RuntimeRawPayloadWriter<'_>) -> std::result::Result<(), E>,
        plan: RawStagePlan,
    ) -> std::result::Result<RuntimeRawPayloadPendingStage, RuntimeRawPayloadStageFillError<E>>
    {
        let crc32c_append = self.runtime_crc32c_append_dispatch();
        #[cfg(target_os = "linux")]
        let device_fill = self.provisional_mapped_write(self.state.next_group_id)?;
        self.begin_raw_fill()?;
        let (next_crc, used_non_temporal_store) = {
            // SAFETY: prepare_raw_payload_stage checked arithmetic overflow,
            // bounded this record by the validated block end, and verified the
            // raw block write offsets are inside the append-data region.
            let slot = unsafe {
                self.mapped_segment
                    .tail_window_mut_prevalidated(plan.record_start, plan.record_end_usize)
            };
            let record_header = RecordHeader {
                record_len_bytes: payload_len as u32,
            };
            let record_header_bytes = record_header.to_bytes();
            slot[..crate::constants::DCS_RECORD_HEADER_BYTES].copy_from_slice(&record_header_bytes);
            let pad_start = crate::constants::DCS_RECORD_HEADER_BYTES + payload_len;
            let pad_len = plan.stride - pad_start;
            if pad_len != 0 {
                zero_raw_record_tail_pad(slot, pad_start, pad_len);
            }
            let payload_slot = &mut slot[crate::constants::DCS_RECORD_HEADER_BYTES..pad_start];
            let mut writer = RuntimeRawPayloadWriter::new(
                crc32c_append(plan.previous_crc, &record_header_bytes),
                crc32c_append,
                plan.runtime_policy,
                payload_slot,
            );
            copy_payload_crc(&mut writer).map_err(RuntimeRawPayloadStageFillError::Fill)?;
            let (mut next_crc, used_non_temporal_store) = writer.finish()?;
            if pad_len != 0 {
                next_crc = crc32c_append(next_crc, &ZERO_TAIL_PAD_BYTES_RAW_APPEND[..pad_len]);
            }
            (next_crc, used_non_temporal_store)
        };
        Ok(RuntimeRawPayloadPendingStage {
            #[cfg(target_os = "linux")]
            device_fill,
            writer_id: self.raw_writer_id,
            fill_revision: self.raw_fill_revision,
            plan,
            next_crc,
            used_non_temporal_store,
            _not_send_sync: PhantomData,
        })
    }
}
