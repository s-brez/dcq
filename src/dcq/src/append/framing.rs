use super::*;

/// Build one record frame (RecordHeader + payload + zero padding to 8-byte alignment).
pub fn build_record_bytes(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > u32::MAX as usize {
        return Err(DcqError::InvalidFormat(
            "record_len_bytes",
            "payload exceeds u32::MAX",
        ));
    }
    let header = RecordHeader {
        record_len_bytes: payload.len() as u32,
    };
    let stride = align_up(8 + payload.len(), RECORD_ALIGN_BYTES);
    let mut out = vec![0u8; stride];
    out[..8].copy_from_slice(&header.to_bytes());
    out[8..8 + payload.len()].copy_from_slice(payload);
    Ok(out)
}

/// Validate block CRC/footer consistency.
pub fn validate_block_crc(
    header: &BlockHeader,
    records_region: &[u8],
    footer: &BlockFooter,
) -> bool {
    let Some(record_bytes_without_tail) = header
        .records_bytes
        .checked_sub(header.tail_pad_bytes)
        .map(|value| value as usize)
    else {
        return false;
    };
    if records_region.len() != record_bytes_without_tail {
        return false;
    }

    let mut expected_crc = crc32c_of(records_region);
    if header.tail_pad_bytes as usize > ZERO_TAIL_PAD_BYTES.len() {
        return false;
    }
    if header.tail_pad_bytes > 0 {
        expected_crc = crc32c_append(
            expected_crc,
            &ZERO_TAIL_PAD_BYTES[..header.tail_pad_bytes as usize],
        );
    }
    footer.block_crc32c == expected_crc
        && footer.block_bytes_total_copy == header.block_bytes_total
        && footer.record_count_copy == header.record_count
}
