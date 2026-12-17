use super::*;

impl RuntimeDurabilityAppender {
    /// Read the device controller's seal request for the active mapped append unit.
    pub fn raw_seal_requested(&self) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(map) = &self.mapped_segment.writes {
            return map.seal_requested();
        }
        false
    }

    /// Original physical start cutoff of an outstanding seal request.
    pub fn requested_raw_seal_deadline(&self) -> Option<std::time::Instant> {
        #[cfg(target_os = "linux")]
        if let Some(map) = &self.mapped_segment.writes {
            return map.requested_seal_deadline();
        }
        None
    }

    /// The measured first write precedes the first payload copy into the mapped group.
    pub fn measured_raw_first_fill(&self) -> Option<std::time::Instant> {
        #[cfg(target_os = "linux")]
        if let Some(map) = &self.mapped_segment.writes {
            return map.first_fill();
        }
        None
    }

    /// Return records currently staged in the open raw append unit.
    pub fn open_raw_block_record_count(&self) -> u32 {
        self.open_raw_block
            .map(|block| block.record_count)
            .unwrap_or(0)
    }

    /// Finish the open raw append unit and submit its CommitMarker barrier
    /// without waiting for durability completion.
    pub fn flush_open_raw_block_async(&mut self) -> Result<RuntimeDurabilityPendingCommit> {
        self.ensure_async_submission_capacity()?;
        let Some(block) = self.open_raw_block else {
            return Err(DcqError::FailClosed(
                "raw append-unit flush has no open block",
            ));
        };
        if block.record_count == 0 {
            return Err(DcqError::FailClosed(
                "raw append-unit flush requires staged records",
            ));
        }
        #[cfg(target_os = "linux")]
        if let Some(map) = &self.mapped_segment.writes {
            map.window(block.group_id)
                .map_err(|error| self.prior_barrier_error_or(error))?;
        }
        let shape = raw_block_shape(block.records_region_len, self.append_limits)?;
        let committed_end_target = block
            .write_offset
            .checked_add(shape.block_bytes_total as u64)
            .ok_or(DcqError::HardStop("committed_end_bytes overflow"))?;
        let max_committable_end = self
            .segment_capacity_bytes
            .saturating_sub(SEGMENT_FOOTER_BYTES as u64);
        if committed_end_target > max_committable_end {
            return Err(DcqError::ResourceExhausted(
                "incremental raw append unit exceeds segment capacity",
            ));
        }
        if !self
            .mapped_segment
            .write_pretouch_runway_ready_for_access(committed_end_target)?
        {
            return Err(DcqError::ResourceExhausted(
                "raw append pretouch runway unavailable",
            ));
        }
        let mut block = self.open_raw_block.ok_or(DcqError::FailClosed(
            "raw append unit missing after preflight",
        ))?;

        let tail_start = block
            .write_offset
            .checked_add(BLOCK_HEADER_BYTES as u64)
            .and_then(|value| value.checked_add(block.records_region_len as u64))
            .ok_or(DcqError::HardStop("raw tail pad offset overflow"))?;
        // Padding or the footer replaces the pending slot even if submission fails.
        // MAX is reserved for invalidation and can never identify a pending fill.
        self.raw_fill_revision = self.raw_fill_revision.saturating_add(1);
        if shape.tail_pad_bytes > 0 {
            let tail_end = tail_start
                .checked_add(shape.tail_pad_bytes as u64)
                .ok_or(DcqError::HardStop("raw tail pad range overflow"))?;
            let crc32c_append = self.runtime_crc32c_append_dispatch();
            let tail = self.mapped_segment.tail_window_mut(tail_start, tail_end)?;
            tail.fill(0);
            block.records_region_crc32c = crc32c_append(
                block.records_region_crc32c,
                &ZERO_TAIL_PAD_BYTES_RAW_APPEND[..shape.tail_pad_bytes as usize],
            );
        }
        if block.used_non_temporal_store {
            enforce_streaming_store_ordering_fence();
        }

        let header = BlockHeader {
            block_bytes_total: shape.block_bytes_total as u32,
            record_count: block.record_count,
            records_bytes: shape.records_bytes_total as u32,
            tail_pad_bytes: shape.tail_pad_bytes,
            group_id: block.group_id,
            record_seq_start: block.record_seq_start,
            record_kind: RecordKind::RawCapture,
        };
        let footer = BlockFooter {
            block_bytes_total_copy: shape.block_bytes_total as u32,
            record_count_copy: block.record_count,
            block_crc32c: block.records_region_crc32c,
        };
        let header_bytes = header.to_bytes()?;
        let footer_bytes = footer.to_bytes()?;
        self.mapped_segment
            .copy_from_slice(block.write_offset, &header_bytes)?;
        crate::failpoints::maybe_fail("CP-009")?;
        let footer_offset = block
            .write_offset
            .checked_add(BLOCK_HEADER_BYTES as u64)
            .and_then(|value| value.checked_add(shape.records_bytes_total as u64))
            .ok_or(DcqError::HardStop("raw footer offset overflow"))?;
        self.mapped_segment
            .copy_from_slice(footer_offset, &footer_bytes)?;

        if !self.append_limits.require_single_pass_crc32c {
            let records_start = block
                .write_offset
                .checked_add(BLOCK_HEADER_BYTES as u64)
                .ok_or(DcqError::HardStop("raw records region offset overflow"))?;
            let records_end = records_start
                .checked_add(block.records_region_len as u64)
                .ok_or(DcqError::HardStop("raw records region range overflow"))?;
            let records_region = self
                .mapped_segment
                .tail_window_mut(records_start, records_end)?;
            if !validate_block_crc(&header, records_region, &footer) {
                return Err(DcqError::FailClosed("block CRC validation failed"));
            }
        }

        let raw_disposition_seq_next = self
            .submitted_raw_disposition_seq_next
            .checked_add(u64::from(block.record_count))
            .ok_or(DcqError::HardStop("raw terminal sequence overflow"))?;
        let pending = self.submit_presealed_commit_block_for_target_async(
            header,
            footer,
            committed_end_target,
            self.submitted_candidate_seq,
            self.submitted_candidate_disposition_seq_next,
            self.submitted_replay_seq,
            raw_disposition_seq_next,
            block.append_copy_crc_ns,
            block.submit_started,
        )?;
        self.open_raw_block = None;
        Ok(pending)
    }

    /// Seal and durably commit the currently staged raw payload.
    pub fn commit_staged_raw(
        &mut self,
        sink: &mut RuntimeRawCaptureSink,
    ) -> Result<RuntimeDurabilityCommit> {
        let payload = sink.staged_payload().ok_or(DcqError::FailClosed(
            "raw durability commit requires a staged raw payload",
        ))?;
        let next_raw_disposition_seq_next = self
            .submitted_raw_disposition_seq_next
            .checked_add(1)
            .ok_or(DcqError::HardStop("raw terminal sequence overflow"))?;
        let batch = SingleRawCapturePayload(payload);
        let pending = self.submit_raw_capture_payload_batch_async(
            &batch,
            self.submitted_raw_disposition_seq_next,
            self.submitted_candidate_seq,
            self.submitted_candidate_disposition_seq_next,
            self.submitted_replay_seq,
            next_raw_disposition_seq_next,
        )?;
        let completion = self.wait_for_commit_group(pending.group_id)?;
        let commit = RuntimeDurabilityCommit {
            committed_group_id: completion.committed_group_id,
            committed_end_bytes: completion.committed_end_bytes,
        };
        sink.clear_staged_payload();
        Ok(commit)
    }
}
