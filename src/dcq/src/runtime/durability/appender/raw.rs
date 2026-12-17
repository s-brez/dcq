use super::super::*;
use crate::append::{
    enforce_streaming_store_ordering_fence, validate_page_aligned_durability_boundary,
    write_framed_record_fused_crc32c,
};
use std::marker::PhantomData;

const ZERO_TAIL_PAD_BYTES_RAW_APPEND: [u8; 4096] = [0u8; 4096];

#[inline(always)]
fn zero_raw_record_tail_pad(slot: &mut [u8], pad_start: usize, pad_len: usize) {
    debug_assert!(pad_len < crate::constants::RECORD_ALIGN_BYTES);
    match pad_len {
        0 => {}
        1 => slot[pad_start] = 0,
        2 => slot[pad_start..pad_start + 2].copy_from_slice(&[0; 2]),
        3 => slot[pad_start..pad_start + 3].copy_from_slice(&[0; 3]),
        4 => slot[pad_start..pad_start + 4].copy_from_slice(&0u32.to_le_bytes()),
        5 => {
            slot[pad_start..pad_start + 4].copy_from_slice(&0u32.to_le_bytes());
            slot[pad_start + 4] = 0;
        }
        6 => {
            slot[pad_start..pad_start + 4].copy_from_slice(&0u32.to_le_bytes());
            slot[pad_start + 4..pad_start + 6].copy_from_slice(&[0; 2]);
        }
        7 => {
            slot[pad_start..pad_start + 4].copy_from_slice(&0u32.to_le_bytes());
            slot[pad_start + 4..pad_start + 7].copy_from_slice(&[0; 3]);
        }
        _ => slot[pad_start..pad_start + pad_len].fill(0),
    }
}

#[derive(Debug, Clone, Copy)]
struct RawBlockShape {
    records_bytes_total: usize,
    tail_pad_bytes: u32,
    block_bytes_total: usize,
}

#[derive(Debug, Clone, Copy)]
struct RawStagePlan {
    runtime_policy: SealRuntimePolicy,
    previous_crc: u32,
    previous_record_count: u32,
    previous_records_region_len: usize,
    next_record_count: u32,
    next_records_region_len: usize,
    projected_block_bytes: u64,
    record_start: usize,
    record_end_usize: usize,
    stride: usize,
    copy_started: RuntimeTimingStart,
}

/// Copied raw payload bytes and CRC state awaiting open-block metadata
/// acceptance.
#[must_use = "finish or drop the pending raw payload stage; dropping aborts metadata acceptance"]
#[derive(Debug)]
pub struct RuntimeRawPayloadPendingStage {
    #[cfg(target_os = "linux")]
    device_fill: Option<crate::barrier::write_deadline::ProvisionalWrite>,
    writer_id: u64,
    fill_revision: u64,
    plan: RawStagePlan,
    next_crc: u32,
    used_non_temporal_store: bool,
    _not_send_sync: PhantomData<*mut ()>,
}

impl RuntimeRawPayloadPendingStage {
    /// Explicitly abandon copied raw payload bytes before metadata acceptance.
    ///
    /// The copied bytes remain unreachable volatile tail: no raw disposition
    /// sequence, CommitMarker barrier, replay proof, or downstream ACK can
    /// observe them until a later successful stage accepts metadata and submits
    /// a raw barrier.
    #[inline(always)]
    pub fn discard(self) {}
}

fn raw_payload_stride(payload_len: usize) -> Result<usize> {
    let unaligned = crate::constants::DCS_RECORD_HEADER_BYTES
        .checked_add(payload_len)
        .ok_or(DcqError::HardStop("raw ingress record size overflow"))?;
    Ok(crate::constants::align_up(unaligned, RECORD_ALIGN_BYTES))
}

fn raw_block_shape(records_region_len: usize, limits: AppendLimits) -> Result<RawBlockShape> {
    if records_region_len == 0 {
        return Err(DcqError::FailClosed(
            "raw append-unit flush requires at least one staged record",
        ));
    }
    if records_region_len > limits.records_bytes_max as usize {
        return Err(DcqError::HardStop(
            "records region exceeds records_bytes_max",
        ));
    }
    let mut tail_pad_bytes = 0u32;
    if limits.page_size > 0 {
        let block_without_pad = BLOCK_HEADER_BYTES + records_region_len + BLOCK_FOOTER_BYTES;
        let aligned_block_end =
            crate::constants::align_up(block_without_pad, limits.page_size as usize);
        let pad = aligned_block_end.saturating_sub(block_without_pad);
        if pad > 4095 {
            return Err(DcqError::InvalidFormat("tail_pad_bytes", "must be <= 4095"));
        }
        tail_pad_bytes = pad as u32;
    }
    let records_bytes_total = records_region_len
        .checked_add(tail_pad_bytes as usize)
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
    if limits.page_size > 0 {
        validate_page_aligned_durability_boundary(
            block_bytes_total as u64,
            limits.page_size as u64,
        )?;
    }
    Ok(RawBlockShape {
        records_bytes_total,
        tail_pad_bytes,
        block_bytes_total,
    })
}

#[inline]
fn add_raw_stage_stride_to_records_region_len(
    records_region_len: usize,
    stride: usize,
) -> Result<usize> {
    records_region_len
        .checked_add(stride)
        .ok_or(DcqError::HardStop("records region size overflow"))
}

pub(super) fn raw_payload_batch_block_bytes<B: RawCapturePayloadBatch + ?Sized>(
    payloads: &B,
    limits: AppendLimits,
) -> Result<u64> {
    let record_count = payloads.raw_capture_payload_count();
    if record_count == 0 {
        return Err(DcqError::FailClosed(
            "runtime durability appender requires non-empty raw ingress batch",
        ));
    }
    let mut records_region_len = 0usize;
    for index in 0..record_count {
        let payload = payloads.raw_capture_payload(index);
        if payload.len() > limits.max_raw_record_bytes as usize {
            return Err(DcqError::HardStop("record payload exceeds configured max"));
        }
        records_region_len = add_raw_stage_stride_to_records_region_len(
            records_region_len,
            raw_payload_stride(payload.len())?,
        )?;
    }
    Ok(raw_block_shape(records_region_len, limits)?.block_bytes_total as u64)
}

mod flush;
mod prepare;
mod projection;
mod stage;
