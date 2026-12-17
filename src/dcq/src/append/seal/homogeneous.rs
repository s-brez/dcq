use super::*;

struct HomogeneousFixed32PayloadBatchView<'a> {
    record_kind: RecordKind,
    payloads: &'a [[u8; 32]],
}

impl AppendRecordBatchView for HomogeneousFixed32PayloadBatchView<'_> {
    #[inline(always)]
    fn len(&self) -> usize {
        self.payloads.len()
    }

    #[inline(always)]
    fn kind(&self, _index: usize) -> RecordKind {
        self.record_kind
    }

    #[inline(always)]
    fn payload(&self, index: usize) -> &[u8] {
        &self.payloads[index]
    }

    #[inline(always)]
    fn metadata(&self, _index: usize) -> Option<AppendRecordMetadata> {
        None
    }
}

/// Build and seal a homogeneous block of fixed-width metadata payloads into
/// caller-provided buffers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_homogeneous_fixed32_payload_batch_into(
    group_id: u64,
    record_seq_start: u64,
    record_kind: RecordKind,
    payloads: &[[u8; 32]],
    limits: AppendLimits,
    records_region: &mut Vec<u8>,
    bytes: &mut Vec<u8>,
    runtime_policy: SealRuntimePolicy,
) -> Result<(BlockHeader, BlockFooter)> {
    let batch = HomogeneousFixed32PayloadBatchView {
        record_kind,
        payloads,
    };
    seal_homogeneous_block_batch_view_into(
        group_id,
        record_seq_start,
        &batch,
        limits,
        records_region,
        bytes,
        runtime_policy,
    )
}

/// Build and seal a homogeneous block from record views into caller-provided buffers.
pub(super) fn seal_homogeneous_block_view_into<R: AppendRecordView>(
    group_id: u64,
    record_seq_start: u64,
    records: &[R],
    limits: AppendLimits,
    records_region: &mut Vec<u8>,
    bytes: &mut Vec<u8>,
    runtime_policy: SealRuntimePolicy,
) -> Result<(BlockHeader, BlockFooter)> {
    seal_homogeneous_block_batch_view_into(
        group_id,
        record_seq_start,
        records,
        limits,
        records_region,
        bytes,
        runtime_policy,
    )
}

pub(super) fn seal_homogeneous_block_batch_view_into<B: AppendRecordBatchView + ?Sized>(
    group_id: u64,
    record_seq_start: u64,
    records: &B,
    limits: AppendLimits,
    records_region: &mut Vec<u8>,
    bytes: &mut Vec<u8>,
    runtime_policy: SealRuntimePolicy,
) -> Result<(BlockHeader, BlockFooter)> {
    crate::failpoints::maybe_fail("CP-017")?;
    let records_len = records.len();
    if records_len == 0 {
        return Err(seal_invalid_format_error(
            "records",
            "must contain at least one record",
        ));
    }
    if limits.max_record_bytes == 0 || limits.max_raw_record_bytes == 0 {
        return Err(seal_invalid_format_error(
            "max_record_bytes/max_raw_record_bytes",
            "must be greater than zero",
        ));
    }
    if limits.records_bytes_max == 0 || limits.block_bytes_total_max == 0 {
        return Err(seal_invalid_format_error(
            "records_bytes_max/block_bytes_total_max",
            "must be greater than zero",
        ));
    }

    let record_kind = records.kind(0);
    for index in 1..records_len {
        if records.kind(index) != record_kind {
            return Err(seal_invalid_format_error(
                "record_kind",
                "block must be homogeneous by record kind",
            ));
        }
    }
    if let Some(dcq_kind) = runtime_policy.dcq_kind {
        validate_tier_record_kind(dcq_kind, record_kind)?;
        if dcq_kind == DcqKind::Candidate {
            validate_raw_excluded_from_replay_payload(record_kind)?;
        }
    }
    if matches!(
        record_kind,
        RecordKind::ReplayAdmitRange
            | RecordKind::ReplayExcludeRange
            | RecordKind::ReplayIndexCheckpoint
    ) && record_seq_start != 0
    {
        return Err(seal_hard_stop_error(
            "metadata block record_seq_start must be zero",
        ));
    }
    let block_record_count = if record_kind == RecordKind::NormalizedDbn {
        let mut logical_record_count = 0u32;
        for index in 0..records_len {
            let metadata = records.metadata(index).ok_or_else(|| {
                seal_hard_stop_error("NORMALIZED_DBN append requires metadata carrier")
            })?;
            if metadata.record_count == 0 {
                return Err(seal_hard_stop_error(
                    "NORMALIZED_DBN append metadata requires record_count > 0",
                ));
            }
            logical_record_count = logical_record_count
                .checked_add(metadata.record_count)
                .ok_or_else(|| {
                    seal_hard_stop_error("NORMALIZED_DBN logical record_count overflow")
                })?;
        }
        logical_record_count
    } else {
        u32::try_from(records_len)
            .map_err(|_| seal_hard_stop_error("block record_count exceeds u32"))?
    };

    validate_single_pass_crc_dispatch(limits, runtime_policy)?;
    let crc32c_append_dispatch = resolve_crc32c_append_dispatch(runtime_policy);

    let mut records_region_len = 0usize;
    for index in 0..records_len {
        let payload = records.payload(index);
        validate_quarantine_record_payload_parts(record_kind, payload, group_id, limits)?;
        let max_len = match record_kind {
            RecordKind::RawCapture => limits.max_raw_record_bytes,
            RecordKind::QuarRaw => limits
                .max_raw_record_bytes
                .saturating_add(QUAR_PREFIX_BYTES as u32)
                .saturating_add(QUAR_DIAG_MAX_BYTES),
            RecordKind::QuarDbn => limits
                .max_record_bytes
                .saturating_add(QUAR_PREFIX_BYTES as u32)
                .saturating_add(QUAR_DIAG_MAX_BYTES),
            _ => limits.max_record_bytes,
        } as usize;
        if payload.len() > max_len {
            return Err(seal_hard_stop_error(
                "record payload exceeds configured max",
            ));
        }
        let stride = align_up(8 + payload.len(), RECORD_ALIGN_BYTES);
        records_region_len = records_region_len
            .checked_add(stride)
            .ok_or_else(|| seal_hard_stop_error("records region size overflow"))?;
    }

    if records_region_len > limits.records_bytes_max as usize {
        return Err(seal_hard_stop_error(
            "records region exceeds records_bytes_max",
        ));
    }

    let mut tail_pad_bytes = 0u32;
    if limits.page_size > 0 {
        let block_without_pad = BLOCK_HEADER_BYTES + records_region_len + BLOCK_FOOTER_BYTES;
        let aligned_block_end = align_up(block_without_pad, limits.page_size as usize);
        let pad = aligned_block_end.saturating_sub(block_without_pad);
        if pad > 4095 {
            return Err(seal_invalid_format_error(
                "tail_pad_bytes",
                "must be <= 4095",
            ));
        }
        tail_pad_bytes = pad as u32;
    }

    let records_bytes_total = records_region_len
        .checked_add(tail_pad_bytes as usize)
        .ok_or_else(|| seal_hard_stop_error("records_bytes overflow"))?;
    if records_bytes_total > limits.records_bytes_max as usize {
        return Err(seal_hard_stop_error(
            "records region exceeds records_bytes_max",
        ));
    }

    let block_bytes_total_usize = BLOCK_HEADER_BYTES
        .checked_add(records_bytes_total)
        .and_then(|value| value.checked_add(BLOCK_FOOTER_BYTES))
        .ok_or_else(|| seal_hard_stop_error("block_bytes_total overflow"))?;
    let block_bytes_total = u32::try_from(block_bytes_total_usize)
        .map_err(|_| seal_hard_stop_error("block_bytes_total exceeds u32"))?;
    if block_bytes_total > limits.block_bytes_total_max {
        return Err(seal_hard_stop_error(
            "block_bytes_total exceeds configured max",
        ));
    }
    if limits.page_size > 0 {
        validate_page_aligned_durability_boundary(
            block_bytes_total as u64,
            limits.page_size as u64,
        )?;
    }
    let required_bytes_len = block_bytes_total as usize;
    let records_region_requires_growth = records_region_len > records_region.capacity();
    let bytes_requires_growth = required_bytes_len > bytes.capacity();
    if runtime_policy.warmup_complete && (records_region_requires_growth || bytes_requires_growth) {
        return Err(seal_hard_stop_error(
            "allocations observed on append hot path after warmup",
        ));
    }
    records_region.clear();
    records_region.resize(records_region_len, 0u8);
    let mut records_region_crc32c = 0u32;
    let mut cursor = 0usize;
    let mut streaming_store_used_any = false;
    let streaming_store_cutoff = streaming_store_cutoff_for_kind(record_kind, runtime_policy);
    if streaming_store_cutoff > 0
        && runtime_policy.certified
        && runtime_policy.warmup_complete
        && !runtime_policy.streaming_store_runtime_verified
    {
        return Err(seal_fail_closed_error(
            "streaming-store cutoff enabled without runtime verification",
        ));
    }
    for index in 0..records_len {
        let payload = records.payload(index);
        let stride = align_up(8 + payload.len(), RECORD_ALIGN_BYTES);
        let end = cursor + stride;
        let slot = &mut records_region[cursor..end];
        let use_streaming_store =
            streaming_store_cutoff > 0 && (payload.len() as u32) >= streaming_store_cutoff;
        let record_write = write_framed_record_fused_crc32c(
            records_region_crc32c,
            slot,
            payload,
            stride,
            use_streaming_store,
            runtime_policy,
            crc32c_append_dispatch,
        )?;
        records_region_crc32c = record_write.crc32c;
        if record_write.used_non_temporal_store {
            streaming_store_used_any = true;
        }
        crate::failpoints::maybe_fail("CP-008")?;
        cursor = end;
    }
    debug_assert_eq!(cursor, records_region_len);
    if streaming_store_used_any {
        enforce_streaming_store_ordering_fence();
    }
    if tail_pad_bytes > 0 {
        records_region_crc32c = crc32c_append_dispatch(
            records_region_crc32c,
            &ZERO_TAIL_PAD_BYTES[..tail_pad_bytes as usize],
        );
    }

    let header = BlockHeader {
        block_bytes_total,
        record_count: block_record_count,
        records_bytes: records_bytes_total as u32,
        tail_pad_bytes,
        group_id,
        record_seq_start,
        record_kind,
    };
    let header_bytes = header.to_bytes()?;
    let footer = BlockFooter {
        block_bytes_total_copy: block_bytes_total,
        record_count_copy: block_record_count,
        block_crc32c: records_region_crc32c,
    };
    let footer_bytes = footer.to_bytes()?;

    bytes.clear();
    bytes.reserve(required_bytes_len.saturating_sub(bytes.len()));
    bytes.extend_from_slice(&header_bytes);
    bytes.extend_from_slice(records_region);
    bytes.resize(
        bytes.len().saturating_add(tail_pad_bytes as usize),
        0, // per spec tail pad bytes must be zero
    );
    crate::failpoints::maybe_fail("CP-009")?;
    bytes.extend_from_slice(&footer_bytes);

    if !limits.require_single_pass_crc32c && !validate_block_crc(&header, records_region, &footer) {
        return Err(seal_fail_closed_error("block CRC validation failed"));
    }

    Ok((header, footer))
}
