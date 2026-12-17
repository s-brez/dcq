use super::*;

pub(super) const RUNTIME_WRITEBACK_SUBMISSION_LEAD_SPIN_NS: u64 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NormalizedDbnDirectPlan {
    pub(super) records_region_len: usize,
    pub(super) tail_pad_bytes: u32,
    pub(super) block_bytes_total: u32,
    pub(super) caller_record_count: u64,
}

pub(super) fn normalized_dbn_direct_block_bytes_from_payload_lengths<
    B: NormalizedDbnPayloadBatch + ?Sized,
>(
    payloads: &B,
    limits: AppendLimits,
) -> Result<NormalizedDbnDirectPlan> {
    let record_count = payloads.normalized_dbn_payload_count();
    if record_count == 0 {
        return Err(DcqError::FailClosed(
            "runtime durability appender requires non-empty NORMALIZED_DBN batch",
        ));
    }
    let mut records_region_len = 0usize;
    let mut caller_record_count = 0u64;
    for index in 0..record_count {
        let payload = payloads.normalized_dbn_payload(index);
        let logical_count = payloads.normalized_dbn_record_count(index);
        if logical_count == 0 {
            return Err(DcqError::FailClosed(
                "NORMALIZED_DBN payload requires record_count > 0",
            ));
        }
        if payload.len() > limits.max_record_bytes as usize {
            return Err(DcqError::HardStop("record payload exceeds configured max"));
        }
        caller_record_count = caller_record_count
            .checked_add(u64::from(logical_count))
            .ok_or(DcqError::HardStop("candidate record sequence overflow"))?;
        records_region_len = records_region_len
            .checked_add(align_up(
                crate::constants::DCS_RECORD_HEADER_BYTES + payload.len(),
                crate::constants::RECORD_ALIGN_BYTES,
            ))
            .ok_or(DcqError::HardStop("records region size overflow"))?;
    }

    if records_region_len > limits.records_bytes_max as usize {
        return Err(DcqError::HardStop(
            "records region exceeds records_bytes_max",
        ));
    }
    let mut tail_pad_bytes = 0usize;
    if limits.page_size > 0 {
        let block_without_pad = BLOCK_HEADER_BYTES + records_region_len + BLOCK_FOOTER_BYTES;
        let aligned_block_end = align_up(block_without_pad, limits.page_size as usize);
        tail_pad_bytes = aligned_block_end.saturating_sub(block_without_pad);
        if tail_pad_bytes > 4095 {
            return Err(DcqError::InvalidFormat("tail_pad_bytes", "must be <= 4095"));
        }
    }
    let records_bytes_total = records_region_len
        .checked_add(tail_pad_bytes)
        .ok_or(DcqError::HardStop("records_bytes overflow"))?;
    if records_bytes_total > limits.records_bytes_max as usize {
        return Err(DcqError::HardStop(
            "records region exceeds records_bytes_max",
        ));
    }
    let block_bytes_total = BLOCK_HEADER_BYTES
        .checked_add(records_bytes_total)
        .and_then(|value| value.checked_add(BLOCK_FOOTER_BYTES))
        .ok_or(DcqError::HardStop("block_bytes_total overflow"))?;
    if block_bytes_total > limits.block_bytes_total_max as usize {
        return Err(DcqError::HardStop(
            "block_bytes_total exceeds configured max",
        ));
    }
    let block_bytes_total = u32::try_from(block_bytes_total)
        .map_err(|_| DcqError::HardStop("block_bytes_total exceeds u32"))?;
    Ok(NormalizedDbnDirectPlan {
        records_region_len,
        tail_pad_bytes: tail_pad_bytes as u32,
        block_bytes_total,
        caller_record_count,
    })
}
