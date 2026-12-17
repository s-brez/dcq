use super::*;

const DBN_RECORD_HEADER_MIN_BYTES: usize = 16;
const DBN_RECORD_LENGTH_MULTIPLIER: usize = 4;
const DBN_UNDEF_TIMESTAMP: u64 = u64::MAX;
const SPOT_DEPTH_DIFF_ENVELOPE_V1_RTYPE: u8 = 0xE0;
const FUTURES_DEPTH_DIFF_ENVELOPE_V1_RTYPE: u8 = 0xE1;
const SPOT_DEPTH_DIFF_ENVELOPE_V1_BYTES: usize = 104;
const FUTURES_DEPTH_DIFF_ENVELOPE_V1_BYTES: usize = 128;

#[inline(always)]
fn upstream_dbn_rtype_len_bytes(rtype: u8) -> Option<usize> {
    match rtype {
        0x00 => Some(48),  // MBP_0 / trades
        0x01 => Some(80),  // MBP_1 / TBBO
        0x0A => Some(368), // MBP_10
        0x11 => Some(56),  // deprecated OHLCV
        0x20..=0x24 => Some(56),
        0x12 => Some(40),  // status
        0x13 => Some(520), // instrument definition
        0x14 => Some(112), // imbalance
        0x15 => Some(320), // gateway error
        0x16 => Some(176), // symbol mapping
        0x17 => Some(320), // system
        0x18 => Some(80),  // statistics
        0xA0 => Some(56),  // MBO
        0xB1 | 0xC0..=0xC4 => Some(80),
        SPOT_DEPTH_DIFF_ENVELOPE_V1_RTYPE => Some(SPOT_DEPTH_DIFF_ENVELOPE_V1_BYTES),
        FUTURES_DEPTH_DIFF_ENVELOPE_V1_RTYPE => Some(FUTURES_DEPTH_DIFF_ENVELOPE_V1_BYTES),
        _ => None,
    }
}

#[inline(always)]
fn upstream_dbn_rtype_requires_market_identity(rtype: u8) -> bool {
    matches!(
        rtype,
        0x00
            | 0x01
            | 0x0A
            | 0x11
            | 0x14
            | 0x18
            | 0x20..=0x24
            | 0xA0
            | 0xB1
            | 0xC0..=0xC4
            | SPOT_DEPTH_DIFF_ENVELOPE_V1_RTYPE
            | FUTURES_DEPTH_DIFF_ENVELOPE_V1_RTYPE
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UpstreamDbnRecordHeader {
    pub(super) record_len: usize,
    pub(super) rtype: u8,
    pub(super) publisher_id: u16,
    pub(super) instrument_id: u32,
    pub(super) ts_event_ns: u64,
}

/// Validated metadata for one DBN record inside an upstream DBN payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedUpstreamDbnRecordMetadata {
    /// Record byte length derived from the DBN record header.
    pub record_len: usize,
    /// Exclusive offset of this record inside the original payload.
    pub record_end_offset: usize,
    /// DCQ append metadata derived from the validated record.
    pub metadata: DbnMicrokernelDerivedMetadata,
}

#[allow(unsafe_code)]
fn read_unaligned_le_u16(bytes: &[u8], offset: usize) -> u16 {
    debug_assert!(offset + 2 <= bytes.len());
    // SAFETY: callers validate the offset range before calling; DBN records do
    // not require native alignment for fields inside the byte payload.
    u16::from_le(unsafe { std::ptr::read_unaligned(bytes.as_ptr().add(offset) as *const u16) })
}

#[allow(unsafe_code)]
fn read_unaligned_le_u32(bytes: &[u8], offset: usize) -> u32 {
    debug_assert!(offset + 4 <= bytes.len());
    // SAFETY: callers validate the offset range before calling.
    u32::from_le(unsafe { std::ptr::read_unaligned(bytes.as_ptr().add(offset) as *const u32) })
}

#[allow(unsafe_code)]
fn read_unaligned_le_u64(bytes: &[u8], offset: usize) -> u64 {
    debug_assert!(offset + 8 <= bytes.len());
    // SAFETY: callers validate the offset range before calling.
    u64::from_le(unsafe { std::ptr::read_unaligned(bytes.as_ptr().add(offset) as *const u64) })
}

pub(super) fn validate_upstream_dbn_record_header(
    payload: &[u8],
    offset: usize,
    max_record_bytes: u32,
) -> Result<UpstreamDbnRecordHeader> {
    if payload.len().saturating_sub(offset) < DBN_RECORD_HEADER_MIN_BYTES {
        return Err(seal_invalid_format_error(
            "normalized_dbn_payload",
            "truncated DBN record header",
        ));
    }
    let length_words = payload[offset] as usize;
    if length_words == 0 {
        return Err(seal_invalid_format_error(
            "normalized_dbn_payload",
            "DBN record length words must be non-zero",
        ));
    }
    let record_len = length_words
        .checked_mul(DBN_RECORD_LENGTH_MULTIPLIER)
        .ok_or_else(|| seal_hard_stop_error("DBN record length overflow"))?;
    if record_len < DBN_RECORD_HEADER_MIN_BYTES {
        return Err(seal_invalid_format_error(
            "normalized_dbn_payload",
            "DBN record length shorter than fixed header",
        ));
    }
    if record_len > max_record_bytes as usize {
        return Err(seal_hard_stop_error(
            "NORMALIZED_DBN DBN record exceeds configured max",
        ));
    }
    let rtype = payload[offset + 1];
    let Some(expected_record_len) = upstream_dbn_rtype_len_bytes(rtype) else {
        return Err(seal_invalid_format_error(
            "normalized_dbn_payload",
            "unsupported DBN rtype",
        ));
    };
    if record_len != expected_record_len {
        return Err(seal_invalid_format_error(
            "normalized_dbn_payload",
            "DBN fixed-size record length does not match rtype schema",
        ));
    }
    let next_offset = offset
        .checked_add(record_len)
        .ok_or_else(|| seal_hard_stop_error("DBN payload offset overflow"))?;
    if next_offset > payload.len() {
        return Err(seal_invalid_format_error(
            "normalized_dbn_payload",
            "DBN record length exceeds payload",
        ));
    }
    let publisher_id = read_unaligned_le_u16(payload, offset + 2);
    let instrument_id = read_unaligned_le_u32(payload, offset + 4);
    let ts_event_ns = read_unaligned_le_u64(payload, offset + 8);
    if upstream_dbn_rtype_requires_market_identity(rtype) {
        if publisher_id == 0 {
            return Err(seal_invalid_format_error(
                "normalized_dbn_payload",
                "DBN market-data record requires publisher_id",
            ));
        }
        if instrument_id == 0 {
            return Err(seal_invalid_format_error(
                "normalized_dbn_payload",
                "DBN market-data record requires instrument_id",
            ));
        }
        if ts_event_ns == DBN_UNDEF_TIMESTAMP {
            return Err(seal_invalid_format_error(
                "normalized_dbn_payload",
                "DBN market-data record requires ts_event",
            ));
        }
    }
    Ok(UpstreamDbnRecordHeader {
        record_len,
        rtype,
        publisher_id,
        instrument_id,
        ts_event_ns,
    })
}

#[inline(always)]
fn dbn_metadata_from_first_header(
    record_count: u32,
    payload_len_bytes: u32,
    header: UpstreamDbnRecordHeader,
) -> DbnMicrokernelDerivedMetadata {
    DbnMicrokernelDerivedMetadata {
        record_count,
        payload_len_bytes,
        derived_flags: u32::from(header.rtype),
        filter_key64: ((u64::from(header.publisher_id)) << 32) | u64::from(header.instrument_id),
        ts_event_ns: header.ts_event_ns,
        instrument_id: header.instrument_id,
        first_rtype: header.rtype,
        first_publisher_id: header.publisher_id,
        first_instrument_id: header.instrument_id,
        first_ts_event_ns: header.ts_event_ns,
    }
}

fn for_each_upstream_dbn_record(
    payload: &[u8],
    max_record_bytes: u32,
    mut visit: impl FnMut(&[u8], UpstreamDbnRecordHeader) -> Result<()>,
) -> Result<()> {
    if payload.len() < DBN_RECORD_HEADER_MIN_BYTES {
        return Err(seal_invalid_format_error(
            "normalized_dbn_payload",
            "DBN record shorter than fixed header",
        ));
    }

    let mut offset = 0usize;
    while offset < payload.len() {
        let header = validate_upstream_dbn_record_header(payload, offset, max_record_bytes)?;
        let next_offset = offset
            .checked_add(header.record_len)
            .ok_or_else(|| seal_hard_stop_error("DBN payload offset overflow"))?;
        visit(&payload[offset..next_offset], header)?;
        offset = next_offset;
    }
    Ok(())
}

/// Validate one upstream DBN record at `offset` and return the record extent plus
/// the metadata needed by trusted NORMALIZED_DBN append.
pub fn derive_upstream_dbn_record_metadata_at(
    payload: &[u8],
    offset: usize,
    max_record_bytes: u32,
) -> Result<ValidatedUpstreamDbnRecordMetadata> {
    let header = validate_upstream_dbn_record_header(payload, offset, max_record_bytes)?;
    let record_end_offset = offset
        .checked_add(header.record_len)
        .ok_or_else(|| seal_hard_stop_error("DBN payload offset overflow"))?;
    Ok(ValidatedUpstreamDbnRecordMetadata {
        record_len: header.record_len,
        record_end_offset,
        metadata: dbn_metadata_from_first_header(1, header.record_len as u32, header),
    })
}

/// Validate an upstream DBN payload and derive the metadata needed by DCQ.
pub fn derive_upstream_dbn_payload_metadata(
    payload: &[u8],
    max_record_bytes: u32,
) -> Result<DbnMicrokernelDerivedMetadata> {
    let mut record_count = 0u32;
    let mut first_rtype = 0u8;
    let mut first_publisher_id = 0u16;
    let mut first_instrument_id = 0u32;
    let mut first_ts_event_ns = 0u64;

    for_each_upstream_dbn_record(payload, max_record_bytes, |_record_payload, header| {
        if record_count == 0 {
            first_rtype = header.rtype;
            first_publisher_id = header.publisher_id;
            first_instrument_id = header.instrument_id;
            first_ts_event_ns = header.ts_event_ns;
        }
        record_count = record_count
            .checked_add(1)
            .ok_or_else(|| seal_hard_stop_error("NORMALIZED_DBN record_count overflow"))?;
        Ok(())
    })?;

    Ok(dbn_metadata_from_first_header(
        record_count,
        payload.len() as u32,
        UpstreamDbnRecordHeader {
            record_len: 0,
            rtype: first_rtype,
            publisher_id: first_publisher_id,
            instrument_id: first_instrument_id,
            ts_event_ns: first_ts_event_ns,
        },
    ))
}
