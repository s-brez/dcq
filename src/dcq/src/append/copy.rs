use super::*;

pub(super) fn streaming_store_cutoff_for_kind(
    record_kind: RecordKind,
    runtime_policy: SealRuntimePolicy,
) -> u32 {
    match record_kind {
        RecordKind::RawCapture | RecordKind::QuarRaw => {
            runtime_policy.raw_streaming_store_cutoff_bytes
        }
        _ => runtime_policy.streaming_store_cutoff_bytes,
    }
}

fn streaming_store_backend_available() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        return true;
    }
    #[allow(unreachable_code)]
    false
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
fn copy_payload_non_temporal_x86_64(dst: &mut [u8], src: &[u8]) -> bool {
    use core::arch::x86_64::_mm_stream_si64;

    debug_assert_eq!(dst.len(), src.len());
    if src.is_empty() {
        return false;
    }

    let mut offset = 0usize;
    let misalignment = (dst.as_ptr() as usize) & 0x7;
    if misalignment != 0 {
        let lead = (8usize - misalignment).min(src.len());
        dst[..lead].copy_from_slice(&src[..lead]);
        offset = lead;
    }

    let mut used_non_temporal_store = false;
    while offset + 8 <= src.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&src[offset..offset + 8]);
        let word = i64::from_le_bytes(chunk);
        // SAFETY: `offset` is advanced to an 8-byte boundary before this loop.
        // The destination pointer is valid for writes of 8 bytes and does not
        // outlive `dst`.
        unsafe {
            _mm_stream_si64(dst.as_mut_ptr().add(offset) as *mut i64, word);
        }
        offset += 8;
        used_non_temporal_store = true;
    }

    if offset < src.len() {
        dst[offset..].copy_from_slice(&src[offset..]);
    }

    used_non_temporal_store
}

fn copy_payload_maybe_streaming_store(
    dst: &mut [u8],
    src: &[u8],
    use_streaming_store: bool,
) -> Result<bool> {
    if !use_streaming_store {
        dst.copy_from_slice(src);
        return Ok(false);
    }
    if !streaming_store_backend_available() {
        return Err(seal_fail_closed_error(
            "streaming-store cutoff enabled but runtime non-temporal backend is unavailable",
        ));
    }

    #[cfg(target_arch = "x86_64")]
    {
        return Ok(copy_payload_non_temporal_x86_64(dst, src));
    }
    #[allow(unreachable_code)]
    {
        Ok(false)
    }
}

fn slices_overlap(dst: *const u8, dst_len: usize, src: *const u8, src_len: usize) -> bool {
    if dst_len == 0 || src_len == 0 {
        return false;
    }
    let dst_start = dst as usize;
    let src_start = src as usize;
    let Some(dst_end) = dst_start.checked_add(dst_len) else {
        return true;
    };
    let Some(src_end) = src_start.checked_add(src_len) else {
        return true;
    };
    dst_start < src_end && src_start < dst_end
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
#[allow(unsafe_code)]
unsafe fn copy_payload_crc32c_x86_sse42(
    crc_prev: u32,
    dst: *mut u8,
    src: *const u8,
    len: usize,
    use_streaming_store: bool,
) -> (u32, bool) {
    use core::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8, _mm_stream_si64};

    let mut crc = (!crc_prev) as u64;
    let mut offset = 0usize;
    let mut used_non_temporal_store = false;

    if use_streaming_store {
        while offset < len && ((unsafe { dst.add(offset) } as usize) & 0x7) != 0 {
            // SAFETY: caller validates `dst..dst+len` and `src..src+len` as
            // non-overlapping, in-bounds regions. `offset < len` holds here.
            let byte = unsafe { src.add(offset).read() };
            // SAFETY: same region validation as above.
            unsafe { dst.add(offset).write(byte) };
            crc = u64::from(_mm_crc32_u8(crc as u32, byte));
            offset += 1;
        }
    }

    while offset + 8 <= len {
        // SAFETY: `offset + 8 <= len`; unaligned source loads are accepted.
        let word = unsafe { std::ptr::read_unaligned(src.add(offset) as *const u64) };
        if use_streaming_store {
            // SAFETY: streaming stores require an aligned 8-byte destination;
            // the leading loop above established that alignment.
            unsafe { _mm_stream_si64(dst.add(offset) as *mut i64, word as i64) };
            used_non_temporal_store = true;
        } else {
            // SAFETY: `offset + 8 <= len`; destination may be unaligned.
            unsafe { std::ptr::write_unaligned(dst.add(offset) as *mut u64, word) };
        }
        crc = _mm_crc32_u64(crc, u64::from_le(word));
        offset += 8;
    }

    while offset < len {
        // SAFETY: `offset < len` and caller validated the regions.
        let byte = unsafe { src.add(offset).read() };
        // SAFETY: same region validation as above.
        unsafe { dst.add(offset).write(byte) };
        crc = u64::from(_mm_crc32_u8(crc as u32, byte));
        offset += 1;
    }

    (!(crc as u32), used_non_temporal_store)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
#[allow(unsafe_code)]
unsafe fn copy_payload_crc32c_aarch64_crc(
    crc_prev: u32,
    dst: *mut u8,
    src: *const u8,
    len: usize,
) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd};

    let mut crc = !crc_prev;
    let mut offset = 0usize;
    while offset + 8 <= len {
        // SAFETY: `offset + 8 <= len`; unaligned source loads are accepted.
        let word = unsafe { std::ptr::read_unaligned(src.add(offset) as *const u64) };
        // SAFETY: caller validates destination for the same byte range.
        unsafe { std::ptr::write_unaligned(dst.add(offset) as *mut u64, word) };
        crc = __crc32cd(crc, u64::from_le(word));
        offset += 8;
    }
    while offset < len {
        // SAFETY: `offset < len` and caller validated the regions.
        let byte = unsafe { src.add(offset).read() };
        // SAFETY: same region validation as above.
        unsafe { dst.add(offset).write(byte) };
        crc = __crc32cb(crc, byte);
        offset += 1;
    }
    !crc
}

#[inline(always)]
#[allow(unsafe_code)]
fn copy_payload_crc32c_maybe_streaming_store(
    crc_prev: u32,
    dst: &mut [u8],
    src: &[u8],
    use_streaming_store: bool,
    runtime_policy: SealRuntimePolicy,
    crc32c_append_dispatch: CrcAppendDispatch,
) -> Result<(u32, bool)> {
    if dst.len() != src.len() {
        return Err(seal_hard_stop_error(
            "fused copy+CRC payload span length mismatch",
        ));
    }
    if slices_overlap(dst.as_ptr(), dst.len(), src.as_ptr(), src.len()) {
        return Err(seal_fail_closed_error(
            "fused copy+CRC requires non-overlapping source and destination spans",
        ));
    }
    if src.is_empty() {
        return Ok((crc_prev, false));
    }
    if use_streaming_store && !streaming_store_backend_available() {
        return Err(seal_fail_closed_error(
            "streaming-store cutoff enabled but runtime non-temporal backend is unavailable",
        ));
    }
    if use_streaming_store
        && runtime_policy.certified
        && runtime_policy.warmup_complete
        && !runtime_policy.streaming_store_runtime_verified
    {
        return Err(seal_fail_closed_error(
            "streaming-store cutoff enabled without runtime verification",
        ));
    }

    match effective_crc_kernel_family(runtime_policy) {
        CrcKernelFamily::K1 => {
            #[cfg(target_arch = "x86_64")]
            {
                // SAFETY: `validate_single_pass_crc_dispatch` and startup
                // selection require SSE4.2 before K1 is used. Source and
                // destination spans are equal length, non-overlapping, and
                // derived from validated caller-owned slices.
                return Ok(unsafe {
                    copy_payload_crc32c_x86_sse42(
                        crc_prev,
                        dst.as_mut_ptr(),
                        src.as_ptr(),
                        src.len(),
                        use_streaming_store,
                    )
                });
            }
            #[cfg(target_arch = "aarch64")]
            {
                // SAFETY: startup selection requires ARM CRC before K1 is used.
                let crc = unsafe {
                    copy_payload_crc32c_aarch64_crc(
                        crc_prev,
                        dst.as_mut_ptr(),
                        src.as_ptr(),
                        src.len(),
                    )
                };
                return Ok((crc, false));
            }
        }
        CrcKernelFamily::K2 | CrcKernelFamily::K3 => {
            return Err(seal_fail_closed_error(
                "startup-selected fused copy+CRC kernel family is reserved and unsupported",
            ));
        }
        CrcKernelFamily::K0 => {}
    }

    let used_non_temporal_store =
        copy_payload_maybe_streaming_store(dst, src, use_streaming_store)?;
    Ok((
        crc32c_append_dispatch(crc_prev, src),
        used_non_temporal_store,
    ))
}

#[inline(always)]
pub(crate) fn copy_payload_fused_crc32c(
    crc_prev: u32,
    dst: &mut [u8],
    src: &[u8],
    runtime_policy: SealRuntimePolicy,
    crc32c_append_dispatch: CrcAppendDispatch,
) -> Result<FusedRecordWrite> {
    let (crc32c, used_non_temporal_store) = copy_payload_crc32c_maybe_streaming_store(
        crc_prev,
        dst,
        src,
        false,
        runtime_policy,
        crc32c_append_dispatch,
    )?;
    Ok(FusedRecordWrite {
        crc32c,
        used_non_temporal_store,
    })
}

#[inline(always)]
#[allow(unsafe_code)]
pub(crate) fn write_framed_record_fused_crc32c(
    crc_prev: u32,
    slot: &mut [u8],
    payload: &[u8],
    stride: usize,
    use_streaming_store: bool,
    runtime_policy: SealRuntimePolicy,
    crc32c_append_dispatch: CrcAppendDispatch,
) -> Result<FusedRecordWrite> {
    if slot.len() != stride {
        return Err(seal_hard_stop_error(
            "fused copy+CRC record slot stride mismatch",
        ));
    }
    let payload_start = crate::constants::DCS_RECORD_HEADER_BYTES;
    let payload_end = payload_start
        .checked_add(payload.len())
        .ok_or_else(|| seal_hard_stop_error("record payload range overflow"))?;
    if payload_end > stride {
        return Err(seal_hard_stop_error(
            "record payload exceeds framed record stride",
        ));
    }

    let dst = slot.as_mut_ptr();
    // SAFETY: `payload_end <= stride == slot.len()`, so `payload_start` is in
    // bounds for the payload subspan start.
    let payload_dst_ptr = unsafe { dst.add(payload_start) } as *const u8;
    if slices_overlap(
        payload_dst_ptr,
        payload.len(),
        payload.as_ptr(),
        payload.len(),
    ) {
        return Err(seal_fail_closed_error(
            "fused copy+CRC requires non-overlapping source and destination spans",
        ));
    }

    let header_bytes = RecordHeader {
        record_len_bytes: payload.len() as u32,
    }
    .to_bytes();
    // SAFETY: `slot.len() == stride` and `payload_end <= stride`, so the fixed
    // 8-byte record header fits inside `slot`.
    unsafe {
        std::ptr::copy_nonoverlapping(header_bytes.as_ptr(), dst, header_bytes.len());
    }
    let mut crc32c = crc32c_append_dispatch(crc_prev, &header_bytes);
    // SAFETY: `payload_end <= stride`; the derived payload span is entirely
    // within `slot` and has exactly `payload.len()` bytes.
    let payload_dst =
        unsafe { std::slice::from_raw_parts_mut(dst.add(payload_start), payload.len()) };
    let (next_crc, used_non_temporal_store) = copy_payload_crc32c_maybe_streaming_store(
        crc32c,
        payload_dst,
        payload,
        use_streaming_store,
        runtime_policy,
        crc32c_append_dispatch,
    )?;
    crc32c = next_crc;

    if payload_end < stride {
        let pad_len = stride - payload_end;
        // SAFETY: `payload_end + pad_len == stride <= slot.len()`.
        unsafe {
            std::ptr::write_bytes(dst.add(payload_end), 0, pad_len);
        }
        crc32c = crc32c_append_dispatch(crc32c, &ZERO_TAIL_PAD_BYTES[..pad_len]);
    }

    Ok(FusedRecordWrite {
        crc32c,
        used_non_temporal_store,
    })
}

#[inline(always)]
#[allow(unsafe_code)]
#[allow(clippy::too_many_arguments)]
pub(super) fn write_upstream_dbn_frame_fused_crc32c(
    crc_prev: u32,
    slot: &mut [u8],
    payload: &[u8],
    stride: usize,
    max_record_bytes: u32,
    use_streaming_store: bool,
    runtime_policy: SealRuntimePolicy,
    crc32c_append_dispatch: CrcAppendDispatch,
) -> Result<(FusedRecordWrite, DbnMicrokernelDerivedMetadata)> {
    if slot.len() != stride {
        return Err(seal_hard_stop_error("fused DBN frame slot stride mismatch"));
    }
    let payload_start = crate::constants::DCS_RECORD_HEADER_BYTES;
    let payload_end = payload_start
        .checked_add(payload.len())
        .ok_or_else(|| seal_hard_stop_error("DBN frame payload range overflow"))?;
    if payload_end > stride {
        return Err(seal_hard_stop_error(
            "DBN frame payload exceeds framed record stride",
        ));
    }

    let dst = slot.as_mut_ptr();
    // SAFETY: `payload_end <= stride == slot.len()`, so `payload_start` is in
    // bounds for the payload subspan start.
    let payload_dst_ptr = unsafe { dst.add(payload_start) } as *const u8;
    if slices_overlap(
        payload_dst_ptr,
        payload.len(),
        payload.as_ptr(),
        payload.len(),
    ) {
        return Err(seal_fail_closed_error(
            "fused DBN frame copy+CRC requires non-overlapping source and destination spans",
        ));
    }

    let header_bytes = RecordHeader {
        record_len_bytes: payload.len() as u32,
    }
    .to_bytes();
    // SAFETY: `slot.len() == stride` and `payload_end <= stride`, so the fixed
    // record header fits inside `slot`.
    unsafe {
        std::ptr::copy_nonoverlapping(header_bytes.as_ptr(), dst, header_bytes.len());
    }
    let mut crc32c = crc32c_append_dispatch(crc_prev, &header_bytes);
    let mut offset = 0usize;
    let mut record_count = 0u32;
    let mut first_rtype = 0u8;
    let mut first_publisher_id = 0u16;
    let mut first_instrument_id = 0u32;
    let mut first_ts_event_ns = 0u64;
    let mut used_non_temporal_store = false;

    while offset < payload.len() {
        let header = validate_upstream_dbn_record_header(payload, offset, max_record_bytes)?;
        if record_count == 0 {
            first_rtype = header.rtype;
            first_publisher_id = header.publisher_id;
            first_instrument_id = header.instrument_id;
            first_ts_event_ns = header.ts_event_ns;
        }
        record_count = record_count
            .checked_add(1)
            .ok_or_else(|| seal_hard_stop_error("NORMALIZED_DBN record_count overflow"))?;
        let next_offset = offset
            .checked_add(header.record_len)
            .ok_or_else(|| seal_hard_stop_error("DBN payload offset overflow"))?;
        // SAFETY: `payload_end <= stride` and `next_offset <= payload.len()` were
        // validated above, so this subspan lies inside the payload section.
        let dst_record = unsafe {
            std::slice::from_raw_parts_mut(dst.add(payload_start + offset), header.record_len)
        };
        let (next_crc, used_store) = copy_payload_crc32c_maybe_streaming_store(
            crc32c,
            dst_record,
            &payload[offset..next_offset],
            use_streaming_store,
            runtime_policy,
            crc32c_append_dispatch,
        )?;
        crc32c = next_crc;
        if used_store {
            used_non_temporal_store = true;
        }
        offset = next_offset;
    }
    if record_count == 0 {
        return Err(seal_invalid_format_error(
            "normalized_dbn_payload",
            "DBN frame must contain at least one record",
        ));
    }

    if payload_end < stride {
        let pad_len = stride - payload_end;
        // SAFETY: `payload_end + pad_len == stride <= slot.len()`.
        unsafe {
            std::ptr::write_bytes(dst.add(payload_end), 0, pad_len);
        }
        crc32c = crc32c_append_dispatch(crc32c, &ZERO_TAIL_PAD_BYTES[..pad_len]);
    }

    Ok((
        FusedRecordWrite {
            crc32c,
            used_non_temporal_store,
        },
        DbnMicrokernelDerivedMetadata {
            record_count,
            payload_len_bytes: payload.len() as u32,
            derived_flags: u32::from(first_rtype),
            filter_key64: ((u64::from(first_publisher_id)) << 32) | u64::from(first_instrument_id),
            ts_event_ns: first_ts_event_ns,
            instrument_id: first_instrument_id,
            first_rtype,
            first_publisher_id,
            first_instrument_id,
            first_ts_event_ns,
        },
    ))
}

#[inline(always)]
#[allow(unsafe_code)]
#[allow(clippy::too_many_arguments)]
pub(super) fn write_trusted_upstream_dbn_frame_fused_crc32c(
    crc_prev: u32,
    slot: &mut [u8],
    payload: &[u8],
    stride: usize,
    metadata: DbnMicrokernelDerivedMetadata,
    use_streaming_store: bool,
    runtime_policy: SealRuntimePolicy,
    crc32c_append_dispatch: CrcAppendDispatch,
) -> Result<FusedRecordWrite> {
    if slot.len() != stride {
        return Err(seal_hard_stop_error(
            "trusted fused DBN frame slot stride mismatch",
        ));
    }
    if metadata.record_count == 0 {
        return Err(seal_fail_closed_error(
            "trusted NORMALIZED_DBN metadata requires record_count > 0",
        ));
    }
    if metadata.payload_len_bytes as usize != payload.len() {
        return Err(seal_fail_closed_error(
            "trusted NORMALIZED_DBN metadata payload length mismatch",
        ));
    }
    let payload_start = crate::constants::DCS_RECORD_HEADER_BYTES;
    let payload_end = payload_start
        .checked_add(payload.len())
        .ok_or_else(|| seal_hard_stop_error("trusted DBN frame payload range overflow"))?;
    if payload_end > stride {
        return Err(seal_hard_stop_error(
            "trusted DBN frame payload exceeds framed record stride",
        ));
    }

    let dst = slot.as_mut_ptr();
    // SAFETY: `payload_end <= stride == slot.len()`, so `payload_start` is in
    // bounds for the payload subspan start.
    let payload_dst_ptr = unsafe { dst.add(payload_start) } as *const u8;
    if slices_overlap(
        payload_dst_ptr,
        payload.len(),
        payload.as_ptr(),
        payload.len(),
    ) {
        return Err(seal_fail_closed_error(
            "trusted fused DBN frame copy+CRC requires non-overlapping source and destination spans",
        ));
    }

    let header_bytes = RecordHeader {
        record_len_bytes: payload.len() as u32,
    }
    .to_bytes();
    // SAFETY: `slot.len() == stride` and `payload_end <= stride`, so the fixed
    // record header fits inside `slot`.
    unsafe {
        std::ptr::copy_nonoverlapping(header_bytes.as_ptr(), dst, header_bytes.len());
    }
    let crc32c = crc32c_append_dispatch(crc_prev, &header_bytes);
    // SAFETY: `payload_end <= stride`; the derived payload span is entirely
    // within `slot` and has exactly `payload.len()` bytes.
    let payload_dst =
        unsafe { std::slice::from_raw_parts_mut(dst.add(payload_start), payload.len()) };
    let (mut crc32c, used_non_temporal_store) = copy_payload_crc32c_maybe_streaming_store(
        crc32c,
        payload_dst,
        payload,
        use_streaming_store,
        runtime_policy,
        crc32c_append_dispatch,
    )?;

    if payload_end < stride {
        let pad_len = stride - payload_end;
        // SAFETY: `payload_end + pad_len == stride <= slot.len()`.
        unsafe {
            std::ptr::write_bytes(dst.add(payload_end), 0, pad_len);
        }
        crc32c = crc32c_append_dispatch(crc32c, &ZERO_TAIL_PAD_BYTES[..pad_len]);
    }

    Ok(FusedRecordWrite {
        crc32c,
        used_non_temporal_store,
    })
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
pub(crate) fn enforce_streaming_store_ordering_fence() {
    use core::arch::x86_64::_mm_sfence;
    // SAFETY: `_mm_sfence` is a process-local ordering fence with no pointer
    // dereferences and is used only after non-temporal writes.
    unsafe {
        _mm_sfence();
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn enforce_streaming_store_ordering_fence() {
    fence(Ordering::Release);
}
