use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuntimeMappedSegmentPretouchStats {
    pub(crate) mode_code: u64,
    pub(crate) adaptive_enabled: bool,
    pub(crate) cpu_budget_pct: u8,
    pub(crate) stride_bytes: usize,
    pub(crate) window_bytes: usize,
    pub(crate) window_max_bytes: usize,
    pub(crate) touched_offsets: u64,
    pub(crate) mapped_bytes: usize,
    pub(crate) pretouched_end_bytes: u64,
}

#[derive(Debug)]
pub(crate) struct RuntimeMappedSegment {
    pub(crate) _file: File,
    #[cfg(target_os = "linux")]
    pub(crate) writes: Option<crate::barrier::write_deadline::MappedWriteClock>,
    pub(crate) mapping: MmapMut,
    pub(crate) capacity_bytes: usize,
    pub(crate) pretouch: RuntimeMappedSegmentPretouchStats,
    activation_crc: Option<u32>,
    pretouched_end_bytes: usize,
}

impl RuntimeMappedSegment {
    #[allow(unsafe_code)]
    pub(crate) fn open(
        segment_path: &Path,
        segment_capacity_bytes: u64,
        pretouch_start_bytes: u64,
        pretouch_config: RuntimeMappedSegmentPretouchConfig,
    ) -> Result<Self> {
        let capacity_bytes = usize::try_from(segment_capacity_bytes)
            .map_err(|_| DcqError::FailClosed("segment capacity exceeds usize"))?;
        let pretouch_start = usize::try_from(pretouch_start_bytes).map_err(|_| {
            DcqError::FailClosed("runtime durability lane pretouch start exceeds usize")
        })?;
        if pretouch_start > capacity_bytes {
            return Err(DcqError::FailClosed(
                "runtime durability lane pretouch start exceeds segment capacity",
            ));
        }
        let pretouch_window_bytes =
            usize::try_from(pretouch_config.window_bytes()).map_err(|_| {
                DcqError::FailClosed("runtime durability lane pretouch window exceeds usize")
            })?;
        let pretouch_window_max_bytes = usize::try_from(pretouch_config.window_max_bytes())
            .map_err(|_| {
                DcqError::FailClosed("runtime durability lane pretouch max window exceeds usize")
            })?;
        let pretouch_stride_bytes =
            usize::try_from(pretouch_config.stride_bytes()).map_err(|_| {
                DcqError::FailClosed("runtime durability lane pretouch stride exceeds usize")
            })?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(segment_path)
            .map_err(|_| {
                DcqError::HardStop("runtime durability lane failed to open segment file")
            })?;
        let file_len = file.metadata().map_err(|_| {
            DcqError::HardStop("runtime durability lane failed to stat segment file")
        })?;
        if file_len.len() != segment_capacity_bytes {
            return Err(DcqError::HardStop(
                "runtime durability lane segment file length does not match header capacity",
            ));
        }
        // SAFETY: the mapped file descriptor stays alive in `_file`, the mapping
        // length is capped to the validated segment capacity, and all writes are
        // bounds-checked before touching the mapping.
        let mapping =
            unsafe { MmapOptions::new().len(capacity_bytes).map_mut(&file) }.map_err(|_| {
                DcqError::HardStop("runtime durability lane failed to mmap segment file")
            })?;
        debug_assert_eq!(mapping.len(), capacity_bytes);
        let mut segment = Self {
            #[cfg(target_os = "linux")]
            writes: crate::barrier::mapped_write_clock(segment_path, &file)?,
            _file: file,
            mapping,
            capacity_bytes,
            activation_crc: None,
            pretouch: RuntimeMappedSegmentPretouchStats {
                mode_code: pretouch_config.mode().code(),
                adaptive_enabled: pretouch_config.adaptive_enabled(),
                cpu_budget_pct: pretouch_config.cpu_budget_pct(),
                stride_bytes: pretouch_stride_bytes,
                window_bytes: pretouch_window_bytes,
                window_max_bytes: pretouch_window_max_bytes,
                touched_offsets: 0,
                mapped_bytes: capacity_bytes,
                pretouched_end_bytes: pretouch_start as u64,
            },
            pretouched_end_bytes: pretouch_start,
        };
        segment
            .extend_write_pretouch_to(pretouch_start.saturating_add(pretouch_window_max_bytes))?;
        segment.validate_pretouched()?;
        Ok(segment)
    }

    pub(super) fn prepare_activation(
        &mut self,
        path: &Path,
        header: &crate::SegmentHeader,
        state: &RuntimeDurabilityState,
    ) -> Result<()> {
        if self.mapping[..crate::SEGMENT_HEADER_BYTES] != header.to_bytes() {
            return Err(DcqError::HardStop(
                "mapped appender generation differs from its header",
            ));
        }
        if state.committed_end_bytes == DATA_START as u64 {
            if !crate::marker::initial_marker_slots(
                &self.mapping[crate::SEGMENT_HEADER_BYTES..DATA_START],
            )? {
                return Err(DcqError::FailClosed(
                    "empty appender already contains marker history",
                ));
            }
        } else {
            // A retained repair may have stopped under an earlier writer
            // that left the header prepared. The caller recovered the
            // records. Check the exact marker again before the first fill.
            let marker = crate::newest_parseable_commit_marker(path)?
                .ok_or(DcqError::FailClosed("reopened appender has no marker"))?;
            if marker.committed_end_bytes != state.committed_end_bytes
                || marker.committed_group_id.checked_add(1) != Some(state.next_group_id)
                || marker.committed_candidate_seq != state.committed_candidate_seq
                || marker.committed_replay_seq_next != state.committed_replay_seq_next
                || (header.segment_state == crate::SegmentState::Prepared
                    && header.dcq_kind != crate::DcqKind::Quarantine)
            {
                return Err(DcqError::FailClosed(
                    "reopened appender differs from recovered marker",
                ));
            }
        }
        match header.segment_state {
            crate::SegmentState::Prepared => {
                write_prefault_mapping_range_with_stride(
                    &mut self.mapping,
                    0,
                    crate::SEGMENT_HEADER_BYTES,
                    self.pretouch.stride_bytes,
                )?;
                self.activation_crc = Some(header.active_crc());
            }
            crate::SegmentState::Active => (),
            _ => {
                return Err(DcqError::FailClosed(
                    "appender requires a prepared or active generation",
                ))
            }
        }
        // Preparation may have run in a different process. A reopened writer
        // may also have failed before its first successful header barrier.
        crate::barrier::mark_segment_header_writeback_dirty(path)
    }

    #[inline(always)]
    fn activate_on_first_write(&mut self) {
        if let Some(crc) = self.activation_crc.take() {
            crate::SegmentHeader::publish_active(&mut self.mapping, crc);
        }
    }

    #[inline(always)]
    pub(crate) fn copy_from_slice(&mut self, offset: u64, bytes: &[u8]) -> Result<()> {
        let start = usize::try_from(offset)
            .map_err(|_| DcqError::HardStop("runtime durability lane write offset overflow"))?;
        let end = start.checked_add(bytes.len()).ok_or(DcqError::HardStop(
            "runtime durability lane write range overflow",
        ))?;
        self.validate_append_data_range(start, end, "sealed append block")?;
        self.activate_on_first_write();
        self.mapping[start..end].copy_from_slice(bytes);
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn tail_window_mut(&mut self, offset: u64, end_exclusive: u64) -> Result<&mut [u8]> {
        let start = usize::try_from(offset)
            .map_err(|_| DcqError::HardStop("runtime durability lane write offset overflow"))?;
        let end = usize::try_from(end_exclusive)
            .map_err(|_| DcqError::HardStop("runtime durability lane write range overflow"))?;
        self.validate_append_data_range(start, end, "direct segment write window")?;
        self.activate_on_first_write();
        Ok(&mut self.mapping[start..end])
    }

    /// Return a mutable append-data window after the caller has already checked
    /// the range against this segment's append bounds.
    ///
    /// # Safety
    ///
    /// `start..end` must be in-bounds for `mapping`, start at or after
    /// `DATA_START`, end at or before `capacity_bytes - SEGMENT_FOOTER_BYTES`,
    /// and be exclusive to the caller for the duration of the borrow.
    #[inline(always)]
    #[allow(unsafe_code)]
    pub(crate) unsafe fn tail_window_mut_prevalidated(
        &mut self,
        start: usize,
        end: usize,
    ) -> &mut [u8] {
        debug_assert!(start <= end);
        debug_assert!(start >= DATA_START);
        debug_assert!(end <= self.capacity_bytes.saturating_sub(SEGMENT_FOOTER_BYTES));
        self.activate_on_first_write();
        // SAFETY: upheld by the caller; debug assertions mirror the checked
        // validation path used by `tail_window_mut`.
        unsafe { self.mapping.get_unchecked_mut(start..end) }
    }

    #[inline(always)]
    fn validate_append_data_range(
        &self,
        start: usize,
        end: usize,
        label: &'static str,
    ) -> Result<()> {
        if start > end {
            return Err(DcqError::HardStop(
                "runtime durability lane write range is inverted",
            ));
        }
        if start < DATA_START {
            return Err(DcqError::HardStop(
                "runtime durability lane write before append data region",
            ));
        }
        let max_committable_end = self.capacity_bytes.saturating_sub(SEGMENT_FOOTER_BYTES);
        if end > max_committable_end {
            return Err(DcqError::ResourceExhausted(match label {
                "sealed append block" => "sealed append block exceeds segment capacity",
                _ => "direct segment write window exceeds segment capacity",
            }));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_pretouched_end_bytes_for_test(&mut self, pretouched_end_bytes: u64) {
        let pretouched_end_bytes = usize::try_from(pretouched_end_bytes).unwrap_or(usize::MAX);
        self.pretouched_end_bytes = pretouched_end_bytes.min(self.capacity_bytes);
        self.pretouch.pretouched_end_bytes = self.pretouched_end_bytes as u64;
    }

    pub(crate) fn maintain_write_pretouch_runway_for_access(
        &mut self,
        access_end: u64,
    ) -> Result<bool> {
        let access_end = usize::try_from(access_end)
            .map_err(|_| DcqError::HardStop("runtime durability lane pretouch end overflow"))?;
        self.maintain_write_pretouch_runway(access_end)
    }

    pub(crate) fn ensure_write_pretouched_for_access(&mut self, access_end: u64) -> Result<bool> {
        let access_end = usize::try_from(access_end)
            .map_err(|_| DcqError::HardStop("runtime durability lane pretouch end overflow"))?;
        let was_ready = self.write_pretouch_runway_ready(access_end);
        self.extend_write_pretouch_to(access_end)?;
        Ok(!was_ready)
    }

    pub(crate) fn write_pretouch_runway_ready_for_access(&self, access_end: u64) -> Result<bool> {
        let access_end = usize::try_from(access_end)
            .map_err(|_| DcqError::HardStop("runtime durability lane pretouch end overflow"))?;
        Ok(self.write_pretouch_runway_ready(access_end))
    }

    pub(crate) fn pretouch_distance_bytes(&self, access_end: u64) -> u64 {
        self.effective_pretouched_end_bytes()
            .saturating_sub(usize::try_from(access_end).unwrap_or(usize::MAX)) as u64
    }

    pub(crate) fn pretouch_snapshot(&self) -> RuntimeMappedSegmentPretouchSnapshot {
        RuntimeMappedSegmentPretouchSnapshot {
            mode_code: self.pretouch.mode_code,
            adaptive_enabled: self.pretouch.adaptive_enabled,
            cpu_budget_pct: self.pretouch.cpu_budget_pct,
            stride_bytes: self.pretouch.stride_bytes as u64,
            window_bytes: self.pretouch.window_bytes as u64,
            window_max_bytes: self.pretouch.window_max_bytes as u64,
            touched_offsets: self.pretouch.touched_offsets,
            mapped_bytes: self.pretouch.mapped_bytes as u64,
            pretouched_end_bytes: self.effective_pretouched_end_bytes() as u64,
        }
    }

    #[cfg(test)]
    pub(crate) fn pretouch_stats(&self) -> RuntimeMappedSegmentPretouchStats {
        let mut pretouch = self.pretouch;
        pretouch.pretouched_end_bytes = self.effective_pretouched_end_bytes() as u64;
        pretouch
    }

    fn validate_pretouched(&self) -> Result<()> {
        if self.pretouch.mapped_bytes != self.capacity_bytes
            || self.pretouch.stride_bytes == 0
            || self.pretouch.window_bytes == 0
            || self.pretouch.window_max_bytes < self.pretouch.window_bytes
            || self.pretouch.cpu_budget_pct > 100
            || (self.pretouch.adaptive_enabled && self.pretouch.cpu_budget_pct == 0)
            || self.pretouch.touched_offsets == 0
            || self.pretouch.pretouched_end_bytes == 0
        {
            return Err(DcqError::FailClosed(
                "runtime durability lane mapped segment pretouch incomplete",
            ));
        }
        Ok(())
    }

    fn maintain_write_pretouch_runway(&mut self, access_end: usize) -> Result<bool> {
        if access_end.saturating_add(self.pretouch.window_bytes)
            <= self.effective_pretouched_end_bytes()
        {
            return Ok(false);
        }
        let target_end = access_end
            .saturating_add(self.pretouch.window_max_bytes)
            .min(self.capacity_bytes);
        self.extend_write_pretouch_to(target_end)?;
        Ok(true)
    }

    fn write_pretouch_runway_ready(&self, access_end: usize) -> bool {
        access_end <= self.effective_pretouched_end_bytes()
    }

    fn effective_pretouched_end_bytes(&self) -> usize {
        self.pretouched_end_bytes.min(self.capacity_bytes)
    }

    fn extend_write_pretouch_to(&mut self, target_end: usize) -> Result<()> {
        if self.capacity_bytes == 0 {
            return Err(DcqError::FailClosed(
                "runtime durability lane mapped empty segment",
            ));
        }
        let target_end = target_end.min(self.capacity_bytes);
        if target_end <= self.pretouched_end_bytes {
            return Ok(());
        }
        let start = self.pretouched_end_bytes;
        let touched_offsets = write_prefault_mapping_range_with_stride(
            &mut self.mapping,
            start,
            target_end,
            self.pretouch.stride_bytes,
        )?;
        self.pretouched_end_bytes = target_end;
        self.pretouch.touched_offsets = self
            .pretouch
            .touched_offsets
            .saturating_add(touched_offsets);
        self.pretouch.pretouched_end_bytes = target_end as u64;
        Ok(())
    }
}

#[allow(unsafe_code)]
fn write_prefault_mapping_range_with_stride(
    mapping: &mut MmapMut,
    start: usize,
    end: usize,
    stride_bytes: usize,
) -> Result<u64> {
    if start >= end || end > mapping.len() {
        return Err(DcqError::FailClosed(
            "runtime durability lane pretouch range outside mapping",
        ));
    }
    if stride_bytes == 0 {
        return Err(DcqError::FailClosed(
            "runtime durability lane pretouch stride must be positive",
        ));
    }
    let mut offset = start;
    let mut last_touched_offset = start;
    let mut touched_offsets = 0u64;
    let mut checksum = 0u8;
    while offset < end {
        // SAFETY: `offset < end <= mapping.len()`. The volatile read/write pair
        // stores the byte already present at the page-stride offset, preserving
        // prepared segment contents while forcing write-side page population.
        unsafe {
            let pointer = mapping.as_mut_ptr().add(offset);
            let value = core::ptr::read_volatile(pointer);
            core::ptr::write_volatile(pointer, value);
            checksum ^= value;
        }
        last_touched_offset = offset;
        touched_offsets = touched_offsets.saturating_add(1);
        let Some(next) = offset.checked_add(stride_bytes) else {
            break;
        };
        if next <= offset {
            break;
        }
        offset = next;
    }
    let last_offset = end - 1;
    let last_touched_by_stride = last_touched_offset / stride_bytes == last_offset / stride_bytes;
    if !last_touched_by_stride {
        // SAFETY: `end - 1` is within the non-empty range.
        unsafe {
            let pointer = mapping.as_mut_ptr().add(last_offset);
            let value = core::ptr::read_volatile(pointer);
            core::ptr::write_volatile(pointer, value);
            checksum ^= value;
        }
        touched_offsets = touched_offsets.saturating_add(1);
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    std::hint::black_box(checksum);
    Ok(touched_offsets)
}
