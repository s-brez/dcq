use super::homogeneous::seal_homogeneous_block_batch_view_into;
use super::*;

/// Build and seal a homogeneous RawCapture block from caller-retained payloads
/// into caller-provided buffers.
pub fn seal_raw_capture_payload_batch_into<B: RawCapturePayloadBatch + ?Sized>(
    group_id: u64,
    record_seq_start: u64,
    payloads: &B,
    limits: AppendLimits,
    records_region: &mut Vec<u8>,
    bytes: &mut Vec<u8>,
    runtime_policy: SealRuntimePolicy,
) -> Result<(BlockHeader, BlockFooter)> {
    let batch = RawCapturePayloadBatchView(payloads);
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

/// Build and seal a homogeneous RawCapture block directly into a caller-owned
/// segment window.
///
/// This is the runtime raw-tier no-bp hot path: it avoids the intermediate
/// block buffer used by generic append sealing while preserving the DCS
/// framing, CRC, alignment, failpoint, and tier-contract checks.
pub fn seal_raw_capture_payload_batch_into_segment<B: RawCapturePayloadBatch + ?Sized>(
    group_id: u64,
    record_seq_start: u64,
    payloads: &B,
    limits: AppendLimits,
    segment_window: &mut [u8],
    runtime_policy: SealRuntimePolicy,
) -> Result<(BlockHeader, BlockFooter)> {
    crate::failpoints::maybe_fail("CP-017")?;
    let records_len = payloads.raw_capture_payload_count();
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

    let record_kind = RecordKind::RawCapture;
    if let Some(dcq_kind) = runtime_policy.dcq_kind {
        validate_tier_record_kind(dcq_kind, record_kind)?;
    }
    let block_record_count = u32::try_from(records_len)
        .map_err(|_| seal_hard_stop_error("block record_count exceeds u32"))?;

    validate_single_pass_crc_dispatch(limits, runtime_policy)?;
    let crc32c_append_dispatch = resolve_crc32c_append_dispatch(runtime_policy);

    let mut records_region_len = 0usize;
    for index in 0..records_len {
        let payload = payloads.raw_capture_payload(index);
        if payload.len() > limits.max_raw_record_bytes as usize {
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
    if segment_window.len() < block_bytes_total_usize {
        return Err(DcqError::ResourceExhausted(
            "sealed append block exceeds direct segment write window",
        ));
    }
    if limits.page_size > 0 {
        validate_page_aligned_durability_boundary(
            block_bytes_total as u64,
            limits.page_size as u64,
        )?;
    }

    let mut records_region_crc32c = 0u32;
    let mut cursor = BLOCK_HEADER_BYTES;
    let records_region_start = cursor;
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
        let payload = payloads.raw_capture_payload(index);
        let stride = align_up(8 + payload.len(), RECORD_ALIGN_BYTES);
        let end = cursor + stride;
        let slot = &mut segment_window[cursor..end];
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
    debug_assert_eq!(cursor - records_region_start, records_region_len);
    if streaming_store_used_any {
        enforce_streaming_store_ordering_fence();
    }
    if tail_pad_bytes > 0 {
        let tail_pad_end = cursor + tail_pad_bytes as usize;
        segment_window[cursor..tail_pad_end].fill(0);
        records_region_crc32c = crc32c_append_dispatch(
            records_region_crc32c,
            &ZERO_TAIL_PAD_BYTES[..tail_pad_bytes as usize],
        );
        cursor = tail_pad_end;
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

    segment_window[..BLOCK_HEADER_BYTES].copy_from_slice(&header_bytes);
    crate::failpoints::maybe_fail("CP-009")?;
    let footer_end = cursor + BLOCK_FOOTER_BYTES;
    segment_window[cursor..footer_end].copy_from_slice(&footer_bytes);
    debug_assert_eq!(footer_end, block_bytes_total_usize);

    if !limits.require_single_pass_crc32c {
        let records_region_end = records_region_start + records_region_len;
        if !validate_block_crc(
            &header,
            &segment_window[records_region_start..records_region_end],
            &footer,
        ) {
            return Err(seal_fail_closed_error("block CRC validation failed"));
        }
    }

    Ok((header, footer))
}
