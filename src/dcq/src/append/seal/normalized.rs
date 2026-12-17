use super::homogeneous::seal_homogeneous_block_batch_view_into;
use super::*;

/// Build and seal a homogeneous NORMALIZED_DBN block from caller-retained payloads
/// into caller-provided buffers.
pub fn seal_normalized_dbn_payload_batch_into<B: NormalizedDbnPayloadBatch + ?Sized>(
    group_id: u64,
    record_seq_start: u64,
    payloads: &B,
    limits: AppendLimits,
    records_region: &mut Vec<u8>,
    bytes: &mut Vec<u8>,
    runtime_policy: SealRuntimePolicy,
) -> Result<(BlockHeader, BlockFooter)> {
    let batch = NormalizedDbnPayloadBatchView(payloads);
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

/// Build and seal an upstream-DBN NORMALIZED_DBN block directly into a segment
/// window. Malformed DBN propagates as an error.
pub fn seal_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn<
    B: NormalizedDbnPayloadBatch + ?Sized,
>(
    group_id: u64,
    record_seq_start: u64,
    payloads: &B,
    limits: AppendLimits,
    segment_window: &mut [u8],
    runtime_policy: SealRuntimePolicy,
) -> Result<(BlockHeader, BlockFooter)> {
    seal_normalized_dbn_payload_batch_into_segment_upstream_dbn_mode(
        group_id,
        record_seq_start,
        payloads,
        limits,
        segment_window,
        runtime_policy,
        true,
    )?
    .ok_or_else(|| {
        seal_fail_closed_error("NORMALIZED_DBN strict upstream DBN path rejected payload")
    })
}

/// Build and seal a validated upstream-DBN NORMALIZED_DBN block directly into a
/// segment window, using caller-carried metadata instead of reparsing payloads.
pub fn seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn<
    B: TrustedNormalizedDbnPayloadBatch + ?Sized,
>(
    group_id: u64,
    record_seq_start: u64,
    payloads: &B,
    limits: AppendLimits,
    segment_window: &mut [u8],
    runtime_policy: SealRuntimePolicy,
) -> Result<(BlockHeader, BlockFooter)> {
    seal_trusted_normalized_dbn_payload_batch_into_segment_upstream_dbn_mode(
        group_id,
        record_seq_start,
        payloads,
        limits,
        segment_window,
        runtime_policy,
        true,
    )?
    .ok_or_else(|| {
        seal_fail_closed_error("trusted NORMALIZED_DBN strict upstream DBN path rejected payload")
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrustedNormalizedDbnSegmentSealPlan {
    pub(crate) records_region_len: usize,
    pub(crate) tail_pad_bytes: u32,
    pub(crate) block_bytes_total: u32,
    pub(crate) caller_record_count: u64,
}

/// Build and seal a validated upstream-DBN NORMALIZED_DBN block directly into a
/// segment window using a caller-precomputed layout plan.
///
/// The plan removes the trusted hot path's duplicate sizing pass. The function
/// still fail-closes if the plan disagrees with payload bytes, metadata, limits,
/// page alignment, or the segment write window.
pub(crate) fn seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn_preplanned<
    B: TrustedNormalizedDbnPayloadBatch + ?Sized,
>(
    group_id: u64,
    record_seq_start: u64,
    payloads: &B,
    limits: AppendLimits,
    segment_window: &mut [u8],
    runtime_policy: SealRuntimePolicy,
    plan: TrustedNormalizedDbnSegmentSealPlan,
) -> Result<(BlockHeader, BlockFooter)> {
    crate::failpoints::maybe_fail("CP-017")?;
    let records_len = payloads.normalized_dbn_payload_count();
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
    if plan.caller_record_count == 0 {
        return Err(seal_fail_closed_error(
            "NORMALIZED_DBN trusted plan requires record_count > 0",
        ));
    }
    if plan.tail_pad_bytes > 4095 {
        return Err(seal_invalid_format_error(
            "tail_pad_bytes",
            "must be <= 4095",
        ));
    }

    let record_kind = RecordKind::NormalizedDbn;
    if let Some(dcq_kind) = runtime_policy.dcq_kind {
        validate_tier_record_kind(dcq_kind, record_kind)?;
        if dcq_kind == DcqKind::Candidate {
            validate_raw_excluded_from_replay_payload(record_kind)?;
        }
    }

    validate_single_pass_crc_dispatch(limits, runtime_policy)?;
    let crc32c_append_dispatch = resolve_crc32c_append_dispatch(runtime_policy);

    let records_bytes_total = plan
        .records_region_len
        .checked_add(plan.tail_pad_bytes as usize)
        .ok_or_else(|| seal_hard_stop_error("records_bytes overflow"))?;
    if plan.records_region_len > limits.records_bytes_max as usize
        || records_bytes_total > limits.records_bytes_max as usize
    {
        return Err(seal_hard_stop_error(
            "records region exceeds records_bytes_max",
        ));
    }
    let block_bytes_total_usize = BLOCK_HEADER_BYTES
        .checked_add(records_bytes_total)
        .and_then(|value| value.checked_add(BLOCK_FOOTER_BYTES))
        .ok_or_else(|| seal_hard_stop_error("block_bytes_total overflow"))?;
    if block_bytes_total_usize != plan.block_bytes_total as usize {
        return Err(seal_fail_closed_error(
            "trusted NORMALIZED_DBN plan block size mismatch",
        ));
    }
    if plan.block_bytes_total > limits.block_bytes_total_max {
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
            plan.block_bytes_total as u64,
            limits.page_size as u64,
        )?;
    }

    let mut records_region_crc32c = 0u32;
    let mut cursor = BLOCK_HEADER_BYTES;
    let records_region_start = cursor;
    let records_region_end = records_region_start
        .checked_add(plan.records_region_len)
        .ok_or_else(|| seal_hard_stop_error("records region size overflow"))?;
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
    let mut block_record_count = 0u32;
    for index in 0..records_len {
        let payload = payloads.normalized_dbn_payload(index);
        let caller_payload_record_count = payloads.normalized_dbn_record_count(index);
        if caller_payload_record_count == 0 {
            return Err(seal_fail_closed_error(
                "NORMALIZED_DBN payload requires record_count > 0",
            ));
        }
        if payload.len() > limits.max_record_bytes as usize {
            return Err(seal_hard_stop_error(
                "record payload exceeds configured max",
            ));
        }
        let stride = align_up(8 + payload.len(), RECORD_ALIGN_BYTES);
        let end = cursor
            .checked_add(stride)
            .ok_or_else(|| seal_hard_stop_error("records region cursor overflow"))?;
        if end > records_region_end {
            return Err(seal_fail_closed_error(
                "trusted NORMALIZED_DBN plan records region mismatch",
            ));
        }
        let slot = &mut segment_window[cursor..end];
        let use_streaming_store =
            streaming_store_cutoff > 0 && (payload.len() as u32) >= streaming_store_cutoff;
        let metadata = payloads.normalized_dbn_derived_metadata(index);
        let record_write = write_trusted_upstream_dbn_frame_fused_crc32c(
            records_region_crc32c,
            slot,
            payload,
            stride,
            metadata,
            use_streaming_store,
            runtime_policy,
            crc32c_append_dispatch,
        )?;
        if metadata.record_count != caller_payload_record_count {
            return Err(seal_fail_closed_error(
                "NORMALIZED_DBN derived DBN record_count does not match caller metadata",
            ));
        }
        block_record_count = block_record_count
            .checked_add(metadata.record_count)
            .ok_or_else(|| seal_hard_stop_error("NORMALIZED_DBN logical record_count overflow"))?;
        records_region_crc32c = record_write.crc32c;
        if record_write.used_non_temporal_store {
            streaming_store_used_any = true;
        }
        crate::failpoints::maybe_fail("CP-008")?;
        cursor = end;
    }
    if cursor != records_region_end {
        return Err(seal_fail_closed_error(
            "trusted NORMALIZED_DBN plan records region mismatch",
        ));
    }
    if u64::from(block_record_count) != plan.caller_record_count {
        return Err(seal_fail_closed_error(
            "NORMALIZED_DBN trusted plan record_count mismatch",
        ));
    }
    if streaming_store_used_any {
        enforce_streaming_store_ordering_fence();
    }
    if plan.tail_pad_bytes > 0 {
        let tail_pad_end = cursor + plan.tail_pad_bytes as usize;
        segment_window[cursor..tail_pad_end].fill(0);
        records_region_crc32c = crc32c_append_dispatch(
            records_region_crc32c,
            &ZERO_TAIL_PAD_BYTES[..plan.tail_pad_bytes as usize],
        );
        cursor = tail_pad_end;
    }

    let header = BlockHeader {
        block_bytes_total: plan.block_bytes_total,
        record_count: block_record_count,
        records_bytes: records_bytes_total as u32,
        tail_pad_bytes: plan.tail_pad_bytes,
        group_id,
        record_seq_start,
        record_kind,
    };
    let header_bytes = header.to_bytes()?;
    let footer = BlockFooter {
        block_bytes_total_copy: plan.block_bytes_total,
        record_count_copy: block_record_count,
        block_crc32c: records_region_crc32c,
    };
    let footer_bytes = footer.to_bytes()?;

    segment_window[..BLOCK_HEADER_BYTES].copy_from_slice(&header_bytes);
    crate::failpoints::maybe_fail("CP-009")?;
    let footer_end = cursor + BLOCK_FOOTER_BYTES;
    segment_window[cursor..footer_end].copy_from_slice(&footer_bytes);
    debug_assert_eq!(footer_end, block_bytes_total_usize);

    if !limits.require_single_pass_crc32c
        && !validate_block_crc(
            &header,
            &segment_window[records_region_start..records_region_end],
            &footer,
        )
    {
        return Err(seal_fail_closed_error("block CRC validation failed"));
    }

    Ok((header, footer))
}

fn seal_normalized_dbn_payload_batch_into_segment_upstream_dbn_mode<
    B: NormalizedDbnPayloadBatch + ?Sized,
>(
    group_id: u64,
    record_seq_start: u64,
    payloads: &B,
    limits: AppendLimits,
    segment_window: &mut [u8],
    runtime_policy: SealRuntimePolicy,
    strict: bool,
) -> Result<Option<(BlockHeader, BlockFooter)>> {
    seal_normalized_dbn_payload_batch_into_segment_upstream_dbn_mode_impl(
        group_id,
        record_seq_start,
        payloads,
        limits,
        segment_window,
        runtime_policy,
        strict,
        |crc_prev,
         _index,
         slot,
         payload,
         stride,
         max_record_bytes,
         use_streaming_store,
         runtime_policy,
         crc32c_append_dispatch| {
            write_upstream_dbn_frame_fused_crc32c(
                crc_prev,
                slot,
                payload,
                stride,
                max_record_bytes,
                use_streaming_store,
                runtime_policy,
                crc32c_append_dispatch,
            )
        },
    )
}

fn seal_trusted_normalized_dbn_payload_batch_into_segment_upstream_dbn_mode<
    B: TrustedNormalizedDbnPayloadBatch + ?Sized,
>(
    group_id: u64,
    record_seq_start: u64,
    payloads: &B,
    limits: AppendLimits,
    segment_window: &mut [u8],
    runtime_policy: SealRuntimePolicy,
    strict: bool,
) -> Result<Option<(BlockHeader, BlockFooter)>> {
    seal_normalized_dbn_payload_batch_into_segment_upstream_dbn_mode_impl(
        group_id,
        record_seq_start,
        payloads,
        limits,
        segment_window,
        runtime_policy,
        strict,
        |crc_prev,
         index,
         slot,
         payload,
         stride,
         _max_record_bytes,
         use_streaming_store,
         runtime_policy,
         crc32c_append_dispatch| {
            let metadata = payloads.normalized_dbn_derived_metadata(index);
            let record_write = write_trusted_upstream_dbn_frame_fused_crc32c(
                crc_prev,
                slot,
                payload,
                stride,
                metadata,
                use_streaming_store,
                runtime_policy,
                crc32c_append_dispatch,
            )?;
            Ok((record_write, metadata))
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_normalized_dbn_payload_batch_into_segment_upstream_dbn_mode_impl<
    B: NormalizedDbnPayloadBatch + ?Sized,
    F,
>(
    group_id: u64,
    record_seq_start: u64,
    payloads: &B,
    limits: AppendLimits,
    segment_window: &mut [u8],
    runtime_policy: SealRuntimePolicy,
    strict: bool,
    mut write_frame: F,
) -> Result<Option<(BlockHeader, BlockFooter)>>
where
    F: FnMut(
        u32,
        usize,
        &mut [u8],
        &[u8],
        usize,
        u32,
        bool,
        SealRuntimePolicy,
        CrcAppendDispatch,
    ) -> Result<(FusedRecordWrite, DbnMicrokernelDerivedMetadata)>,
{
    crate::failpoints::maybe_fail("CP-017")?;
    let records_len = payloads.normalized_dbn_payload_count();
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

    let record_kind = RecordKind::NormalizedDbn;
    if let Some(dcq_kind) = runtime_policy.dcq_kind {
        validate_tier_record_kind(dcq_kind, record_kind)?;
        if dcq_kind == DcqKind::Candidate {
            validate_raw_excluded_from_replay_payload(record_kind)?;
        }
    }

    validate_single_pass_crc_dispatch(limits, runtime_policy)?;
    let crc32c_append_dispatch = resolve_crc32c_append_dispatch(runtime_policy);

    let mut caller_record_count = 0u32;
    let mut records_region_len = 0usize;
    for index in 0..records_len {
        let payload = payloads.normalized_dbn_payload(index);
        let caller_payload_record_count = payloads.normalized_dbn_record_count(index);
        if caller_payload_record_count == 0 {
            return Err(seal_fail_closed_error(
                "NORMALIZED_DBN payload requires record_count > 0",
            ));
        }
        if payload.len() > limits.max_record_bytes as usize {
            return Err(seal_hard_stop_error(
                "record payload exceeds configured max",
            ));
        }
        if !strict {
            match derive_upstream_dbn_payload_metadata(payload, limits.max_record_bytes) {
                Ok(metadata) if metadata.record_count == caller_payload_record_count => {}
                Ok(_) => {
                    return Err(seal_fail_closed_error(
                        "NORMALIZED_DBN derived DBN record_count does not match caller metadata",
                    ));
                }
                Err(DcqError::InvalidFormat(_, _)) => return Ok(None),
                Err(error) => {
                    return Err(error);
                }
            }
        }
        let payload_records_region_len = align_up(8 + payload.len(), RECORD_ALIGN_BYTES);
        caller_record_count = caller_record_count
            .checked_add(caller_payload_record_count)
            .ok_or_else(|| seal_hard_stop_error("NORMALIZED_DBN logical record_count overflow"))?;
        records_region_len = records_region_len
            .checked_add(payload_records_region_len)
            .ok_or_else(|| seal_hard_stop_error("records region size overflow"))?;
    }
    if caller_record_count == 0 {
        return Err(seal_hard_stop_error(
            "NORMALIZED_DBN append metadata requires record_count > 0",
        ));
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
    let mut block_record_count = 0u32;
    for index in 0..records_len {
        let payload = payloads.normalized_dbn_payload(index);
        let caller_payload_record_count = payloads.normalized_dbn_record_count(index);
        let stride = align_up(8 + payload.len(), RECORD_ALIGN_BYTES);
        let end = cursor
            .checked_add(stride)
            .ok_or_else(|| seal_hard_stop_error("records region cursor overflow"))?;
        let slot = &mut segment_window[cursor..end];
        let use_streaming_store =
            streaming_store_cutoff > 0 && (payload.len() as u32) >= streaming_store_cutoff;
        let (record_write, metadata) = match write_frame(
            records_region_crc32c,
            index,
            slot,
            payload,
            stride,
            limits.max_record_bytes,
            use_streaming_store,
            runtime_policy,
            crc32c_append_dispatch,
        ) {
            Ok(value) => value,
            Err(DcqError::InvalidFormat(_, _)) if !strict => return Ok(None),
            Err(error) => return Err(error),
        };
        if metadata.record_count != caller_payload_record_count {
            return Err(seal_fail_closed_error(
                "NORMALIZED_DBN derived DBN record_count does not match caller metadata",
            ));
        }
        block_record_count = block_record_count
            .checked_add(metadata.record_count)
            .ok_or_else(|| seal_hard_stop_error("NORMALIZED_DBN logical record_count overflow"))?;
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

    Ok(Some((header, footer)))
}
