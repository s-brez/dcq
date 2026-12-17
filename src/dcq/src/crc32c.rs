//! CRC32C helpers for DCQ.

use std::ops::Range;

use crate::error::{DcqError, Result};

/// CRC32C test-vector expected value for `b"123456789"`.
pub const CRC32C_TEST_VECTOR: u32 = 0xE306_9283;

/// Compute CRC32C for bytes.
#[inline]
pub fn crc32c_of(data: &[u8]) -> u32 {
    crc32c::crc32c(data)
}

/// Append bytes to an existing CRC32C value using extend semantics.
#[inline]
pub fn crc32c_append(crc_prev: u32, data_next: &[u8]) -> u32 {
    crc32c::crc32c_append(crc_prev, data_next)
}

/// Compute CRC32C across `data` excluding `excluded`.
pub fn crc32c_of_excluding(data: &[u8], excluded: Range<usize>) -> Result<u32> {
    if excluded.start > excluded.end || excluded.end > data.len() {
        return Err(DcqError::InvalidBinary("crc excluded range out of bounds"));
    }
    let head = &data[..excluded.start];
    let tail = &data[excluded.end..];
    let mut crc = crc32c_of(head);
    crc = crc32c_append(crc, tail);
    Ok(crc)
}

/// Best-effort runtime indicator for hardware CRC32C instruction availability.
pub fn crc32c_hardware_available() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        return std::arch::is_x86_feature_detected!("sse4.2");
    }

    #[cfg(target_arch = "aarch64")]
    {
        return std::arch::is_aarch64_feature_detected!("crc");
    }

    #[allow(unreachable_code)]
    false
}
