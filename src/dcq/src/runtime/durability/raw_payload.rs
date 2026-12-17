use super::*;

/// One successful durability commit publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeDurabilityCommit {
    /// Committed group id for this publication.
    pub committed_group_id: u64,
    /// Committed byte boundary after this publication.
    pub committed_end_bytes: u64,
}

/// Fixed proof metadata for one sealed append block submitted to the barrier lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeDurableBlockProof {
    /// Submitted commit-group id.
    pub group_id: u64,
    /// Segment byte offset where this sealed block begins.
    pub block_start_bytes: u64,
    /// Segment byte offset immediately after this sealed block.
    pub block_end_bytes: u64,
    /// Total sealed block bytes from the block header.
    pub block_bytes_total: u32,
    /// First record sequence covered by this block.
    pub record_seq_start: u64,
    /// Number of records covered by this block.
    pub record_count: u32,
    /// Record-region bytes, including tail padding.
    pub records_bytes: u32,
    /// Zero-filled tail padding bytes in the record region.
    pub tail_pad_bytes: u32,
    /// Homogeneous record kind carried by this block.
    pub record_kind: RecordKind,
    /// CRC32C of the record region carried by the block footer.
    pub block_crc32c: u32,
}

/// One append unit submitted to the async barrier lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeDurabilityPendingCommit {
    /// Submitted commit-group id.
    pub group_id: u64,
    /// Byte boundary covered by the submitted barrier.
    pub barrier_submitted_end_bytes: u64,
    /// Bytes held in the volatile submitted-but-uncommitted window.
    pub submitted_block_bytes: u64,
    /// Submitted raw terminal sequence.
    pub raw_disposition_seq_next: u64,
    /// Fixed proof metadata from the sealed block submitted to the barrier lane.
    pub block_proof: RuntimeDurableBlockProof,
}

/// One raw ingress payload staged into an open async durability append unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeRawPayloadStage {
    /// Records staged into the currently open raw append unit after this stage.
    pub open_record_count: u32,
    /// Projected sealed block bytes for the currently open append unit.
    pub projected_block_bytes: u64,
}

/// Error returned while filling one raw payload writer range.
#[derive(Debug)]
pub enum RuntimeRawPayloadWriterError<E> {
    /// DCQ rejected the requested writer range.
    Stage(DcqError),
    /// The caller-provided fill callback failed.
    Fill(E),
}

/// Cursor-owned raw payload writer passed to incremental staging callbacks.
///
/// The writer is the only public object that can advance the payload CRC. It
/// advances linearly through the DCQ-owned payload span, so callers cannot
/// report a CRC over bytes different from the bytes accepted into the span.
pub struct RuntimeRawPayloadWriter<'a> {
    payload: &'a mut [u8],
    crc32c: u32,
    append: CrcAppendDispatch,
    runtime_policy: SealRuntimePolicy,
    written_len: usize,
    used_non_temporal_store: bool,
}

/// CRC observer for caller-copied raw payload bytes.
///
/// The observer keeps fused-copy callers on the same proof path as
/// [`RuntimeRawPayloadWriter`], without routing each observed source slice
/// through a trait object on the hot path.
pub struct RuntimeRawPayloadObserver<'a> {
    crc32c: &'a mut u32,
    observed_len: &'a mut usize,
    append: CrcAppendDispatch,
}

impl RuntimeRawPayloadObserver<'_> {
    /// Extend the staged-record CRC with bytes copied into the accepted payload
    /// span, in source order.
    #[inline(always)]
    pub fn observe(&mut self, bytes: &[u8]) {
        *self.observed_len = self.observed_len.saturating_add(bytes.len());
        *self.crc32c = (self.append)(*self.crc32c, bytes);
    }
}

impl<'a> RuntimeRawPayloadWriter<'a> {
    #[inline(always)]
    pub(crate) fn new(
        crc32c: u32,
        append: CrcAppendDispatch,
        runtime_policy: SealRuntimePolicy,
        payload: &'a mut [u8],
    ) -> Self {
        Self {
            payload,
            crc32c,
            append,
            runtime_policy,
            written_len: 0,
            used_non_temporal_store: false,
        }
    }

    /// Total payload bytes owned by this writer.
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.payload.len()
    }

    /// Return true when the payload span is empty.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }

    /// Bytes still required before the staged payload can be accepted.
    #[inline(always)]
    pub fn remaining(&self) -> usize {
        self.payload.len().saturating_sub(self.written_len)
    }

    /// Copy the next payload bytes and extend CRC from the exact copied source.
    #[inline(always)]
    pub fn copy_from_slice(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self
            .written_len
            .checked_add(bytes.len())
            .ok_or(DcqError::HardStop("raw payload writer range overflow"))?;
        if end > self.payload.len() {
            return Err(DcqError::FailClosed(
                "raw payload writer exceeded payload byte span",
            ));
        }
        let write = crate::append::copy_payload_fused_crc32c(
            self.crc32c,
            &mut self.payload[self.written_len..end],
            bytes,
            self.runtime_policy,
            self.append,
        )?;
        self.crc32c = write.crc32c;
        if write.used_non_temporal_store {
            self.used_non_temporal_store = true;
        }
        self.written_len = end;
        Ok(())
    }

    /// Copy immutable caller-owned bytes and extend CRC over the same source.
    ///
    /// This is for tiny, already materialized metadata prefixes. Venue/FastQueue
    /// payload bytes that can be overwritten while being drained must use the
    /// observed-source copy paths instead.
    ///
    /// # Safety
    ///
    /// The caller must prove `bytes` is immutable for the duration of this call.
    /// In particular, it must not refer to shared venue/FastQueue memory that can
    /// be concurrently overwritten outside Rust aliasing rules.
    #[inline(always)]
    #[allow(unsafe_code)]
    pub unsafe fn copy_from_immutable_slice(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self
            .written_len
            .checked_add(bytes.len())
            .ok_or(DcqError::HardStop("raw payload writer range overflow"))?;
        if end > self.payload.len() {
            return Err(DcqError::FailClosed(
                "raw payload writer exceeded payload byte span",
            ));
        }
        if !bytes.is_empty() {
            // SAFETY: the bounds check above proves the destination range is
            // inside the writer payload span, and slices are non-overlapping
            // because `bytes` is caller-owned immutable metadata.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    self.payload.as_mut_ptr().add(self.written_len),
                    bytes.len(),
                );
            }
            self.crc32c = (self.append)(self.crc32c, bytes);
        }
        self.written_len = end;
        Ok(())
    }

    /// Let a caller fill the next payload range, then extend CRC from the
    /// destination range accepted into the DCQ slot.
    #[inline(always)]
    pub fn fill_next_with<E>(
        &mut self,
        len: usize,
        fill: impl FnOnce(&mut [u8]) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), RuntimeRawPayloadWriterError<E>> {
        let end = self
            .written_len
            .checked_add(len)
            .ok_or(RuntimeRawPayloadWriterError::Stage(DcqError::HardStop(
                "raw payload writer range overflow",
            )))?;
        if end > self.payload.len() {
            return Err(RuntimeRawPayloadWriterError::Stage(DcqError::FailClosed(
                "raw payload writer exceeded payload byte span",
            )));
        }
        fill(&mut self.payload[self.written_len..end])
            .map_err(RuntimeRawPayloadWriterError::Fill)?;
        self.crc32c = (self.append)(self.crc32c, &self.payload[self.written_len..end]);
        self.written_len = end;
        Ok(())
    }

    /// Let a caller fill the next payload range while reporting the exact bytes
    /// copied into that range. The observer may report source slices or slices
    /// from the destination span after they have been written; CRC is extended
    /// over those observed accepted bytes.
    ///
    /// # Safety
    ///
    /// The caller must call `observe` with exactly the byte slices copied into
    /// `dst`, in the same order, and must not mutate already-observed bytes
    /// before returning. Violating that contract can persist bytes whose block
    /// CRC was computed over different accepted data.
    #[inline(always)]
    #[allow(unsafe_code)]
    pub unsafe fn fill_next_with_observed_source<E>(
        &mut self,
        len: usize,
        fill: impl FnOnce(&mut [u8], RuntimeRawPayloadObserver<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), RuntimeRawPayloadWriterError<E>> {
        let end = self
            .written_len
            .checked_add(len)
            .ok_or(RuntimeRawPayloadWriterError::Stage(DcqError::HardStop(
                "raw payload writer range overflow",
            )))?;
        if end > self.payload.len() {
            return Err(RuntimeRawPayloadWriterError::Stage(DcqError::FailClosed(
                "raw payload writer exceeded payload byte span",
            )));
        }

        let append = self.append;
        let mut crc32c = self.crc32c;
        let mut observed_len = 0usize;
        {
            let observer = RuntimeRawPayloadObserver {
                crc32c: &mut crc32c,
                observed_len: &mut observed_len,
                append,
            };
            fill(&mut self.payload[self.written_len..end], observer)
                .map_err(RuntimeRawPayloadWriterError::Fill)?;
        }
        if observed_len != len {
            return Err(RuntimeRawPayloadWriterError::Stage(DcqError::FailClosed(
                "raw payload writer observed byte count mismatch",
            )));
        }
        self.crc32c = crc32c;
        self.written_len = end;
        Ok(())
    }

    /// Copy a caller-prevalidated FastQueue payload range into the next raw
    /// payload span while extending CRC over the copied bytes in source order.
    ///
    /// # Safety
    ///
    /// The caller must prove `source_offset + len` is within the current
    /// FastQueue record without overflow, `source_offset` is 4-byte aligned, and
    /// the enclosing FastQueue copy-token flow will run its post-copy overwrite
    /// check before the consumer cursor advances.
    #[inline(always)]
    #[allow(unsafe_code)]
    pub unsafe fn copy_fastqueue_aligned_range_prevalidated(
        &mut self,
        source_offset: usize,
        len: usize,
        copier: fastqueue::PayloadCopier<'_>,
    ) -> std::result::Result<(), RuntimeRawPayloadWriterError<fastqueue::ReadError>> {
        let end = self
            .written_len
            .checked_add(len)
            .ok_or(RuntimeRawPayloadWriterError::Stage(DcqError::HardStop(
                "raw payload writer range overflow",
            )))?;
        if end > self.payload.len() {
            return Err(RuntimeRawPayloadWriterError::Stage(DcqError::FailClosed(
                "raw payload writer exceeded payload byte span",
            )));
        }
        let append = self.append;
        unsafe {
            self.crc32c = copier
                .copy_aligned_range_to_crc32c_prevalidated(
                    source_offset,
                    &mut self.payload[self.written_len..end],
                    self.crc32c,
                    append,
                )
                .map_err(RuntimeRawPayloadWriterError::Fill)?;
        }
        self.written_len = end;
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn finish(self) -> Result<(u32, bool)> {
        if self.written_len != self.payload.len() {
            return Err(DcqError::FailClosed(
                "raw payload writer did not cover the payload byte span",
            ));
        }
        Ok((self.crc32c, self.used_non_temporal_store))
    }
}

/// Error returned by callback-filled raw payload staging.
#[derive(Debug)]
pub enum RuntimeRawPayloadStageFillError<E> {
    /// DCQ rejected or failed the raw stage before/after the fill callback.
    Stage(DcqError),
    /// The caller-provided fill callback failed before DCQ metadata advanced.
    Fill(E),
}

impl<E> From<DcqError> for RuntimeRawPayloadStageFillError<E> {
    fn from(value: DcqError) -> Self {
        Self::Stage(value)
    }
}
