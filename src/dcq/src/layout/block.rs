use super::*;

/// DCS commit block header (64 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    /// Total block bytes including header+records+footer.
    pub block_bytes_total: u32,
    /// Number of records.
    pub record_count: u32,
    /// Record-region bytes.
    pub records_bytes: u32,
    /// Tail padding bytes.
    pub tail_pad_bytes: u32,
    /// Group id.
    pub group_id: u64,
    /// Record sequence start.
    pub record_seq_start: u64,
    /// Record kind.
    pub record_kind: RecordKind,
}

impl BlockHeader {
    /// Serialize a block header and compute header CRC.
    pub fn to_bytes(&self) -> Result<[u8; BLOCK_HEADER_BYTES]> {
        if self.record_count == 0 {
            return Err(DcqError::InvalidFormat("record_count", "must be > 0"));
        }
        if self.tail_pad_bytes > 4095 {
            return Err(DcqError::InvalidFormat("tail_pad_bytes", "must be <= 4095"));
        }
        if self.records_bytes < self.tail_pad_bytes {
            return Err(DcqError::InvalidFormat(
                "records_bytes",
                "must be >= tail_pad_bytes",
            ));
        }
        let computed_total = (BLOCK_HEADER_BYTES as u32)
            .checked_add(self.records_bytes)
            .and_then(|value| value.checked_add(BLOCK_FOOTER_BYTES as u32))
            .ok_or(DcqError::InvalidFormat(
                "block_bytes_total",
                "BLOCK_HEADER_BYTES + records_bytes + BLOCK_FOOTER_BYTES overflows u32",
            ))?;
        if self.block_bytes_total != computed_total {
            return Err(DcqError::InvalidFormat(
                "block_bytes_total",
                "must equal BLOCK_HEADER_BYTES + records_bytes + BLOCK_FOOTER_BYTES",
            ));
        }

        let mut out = [0u8; BLOCK_HEADER_BYTES];
        write_u32(&mut out, 0, DCS_BLOCK_HEADER_MAGIC);
        write_u16(&mut out, 4, DCS_BLOCK_HEADER_VERSION);
        write_u16(&mut out, 6, BLOCK_HEADER_BYTES as u16);
        write_u32(&mut out, 8, self.block_bytes_total);
        write_u32(&mut out, 12, self.record_count);
        write_u32(&mut out, 16, self.records_bytes);
        write_u32(&mut out, 20, self.tail_pad_bytes);
        write_u32(&mut out, 24, 0);
        write_u64(&mut out, 28, self.group_id);
        write_u64(&mut out, 36, self.record_seq_start);
        write_u16(&mut out, 44, self.record_kind as u16);
        write_u16(&mut out, 46, 0);
        write_u64(&mut out, 52, 0);
        let crc = crc32c_of_excluding(&out, BLOCK_HEADER_CRC_OFFSET..BLOCK_HEADER_CRC_OFFSET + 4)?;
        write_u32(&mut out, BLOCK_HEADER_CRC_OFFSET, crc);
        Ok(out)
    }

    /// Parse and validate block header.
    pub fn from_bytes(input: &[u8; BLOCK_HEADER_BYTES]) -> Result<Self> {
        if read_u32(input, 0) != DCS_BLOCK_HEADER_MAGIC {
            return Err(DcqError::InvalidFixed {
                field: "block_header.magic",
                expected: DCS_BLOCK_HEADER_MAGIC as u64,
                actual: read_u32(input, 0) as u64,
            });
        }
        if read_u16(input, 4) != DCS_BLOCK_HEADER_VERSION {
            return Err(DcqError::InvalidFixed {
                field: "block_header.version",
                expected: DCS_BLOCK_HEADER_VERSION as u64,
                actual: read_u16(input, 4) as u64,
            });
        }
        if read_u16(input, 6) != BLOCK_HEADER_BYTES as u16 {
            return Err(DcqError::InvalidFixed {
                field: "block_header.header_len",
                expected: BLOCK_HEADER_BYTES as u64,
                actual: read_u16(input, 6) as u64,
            });
        }
        if read_u32(input, 24) != 0
            || read_u16(input, 46) != 0
            || read_u64(input, 52) != 0
            || read_u32(input, 60) != 0
        {
            return Err(DcqError::NonZeroPadding {
                field: "block_header.reserved",
            });
        }
        let observed_crc = read_u32(input, BLOCK_HEADER_CRC_OFFSET);
        let expected_crc =
            crc32c_of_excluding(input, BLOCK_HEADER_CRC_OFFSET..BLOCK_HEADER_CRC_OFFSET + 4)?;
        if observed_crc != expected_crc {
            return Err(DcqError::CrcMismatch {
                field: "block_header.header_crc32c",
                expected: expected_crc,
                actual: observed_crc,
            });
        }

        let header = Self {
            block_bytes_total: read_u32(input, 8),
            record_count: read_u32(input, 12),
            records_bytes: read_u32(input, 16),
            tail_pad_bytes: read_u32(input, 20),
            group_id: read_u64(input, 28),
            record_seq_start: read_u64(input, 36),
            record_kind: RecordKind::from_u16(read_u16(input, 44))?,
        };

        if header.record_count == 0 {
            return Err(DcqError::InvalidFormat("record_count", "must be > 0"));
        }
        if header.tail_pad_bytes > 4095 {
            return Err(DcqError::InvalidFormat("tail_pad_bytes", "must be <= 4095"));
        }
        if header.records_bytes < header.tail_pad_bytes {
            return Err(DcqError::InvalidFormat(
                "records_bytes",
                "must be >= tail_pad_bytes",
            ));
        }
        let expected_total = (BLOCK_HEADER_BYTES as u32)
            .checked_add(header.records_bytes)
            .and_then(|value| value.checked_add(BLOCK_FOOTER_BYTES as u32))
            .ok_or(DcqError::InvalidFormat(
                "block_bytes_total",
                "BLOCK_HEADER_BYTES + records_bytes + BLOCK_FOOTER_BYTES overflows u32",
            ))?;
        if header.block_bytes_total != expected_total {
            return Err(DcqError::InvalidFormat(
                "block_bytes_total",
                "must equal BLOCK_HEADER_BYTES + records_bytes + BLOCK_FOOTER_BYTES",
            ));
        }
        Ok(header)
    }
}

/// DCS commit block footer (48 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockFooter {
    /// Block bytes total copy.
    pub block_bytes_total_copy: u32,
    /// Record count copy.
    pub record_count_copy: u32,
    /// CRC32C over the record region.
    pub block_crc32c: u32,
}

impl BlockFooter {
    /// Serialize footer and compute footer CRC.
    pub fn to_bytes(&self) -> Result<[u8; BLOCK_FOOTER_BYTES]> {
        let mut out = [0u8; BLOCK_FOOTER_BYTES];
        write_u32(&mut out, 0, DCS_BLOCK_FOOTER_MAGIC);
        write_u16(&mut out, 4, DCS_BLOCK_FOOTER_VERSION);
        write_u16(&mut out, 6, BLOCK_FOOTER_BYTES as u16);
        write_u32(&mut out, 8, self.block_bytes_total_copy);
        write_u32(&mut out, 12, self.record_count_copy);
        write_u32(&mut out, 16, self.block_crc32c);
        write_u64(&mut out, 24, 0);
        write_u64(&mut out, 32, 0);
        write_u64(&mut out, 40, 0);
        let crc = crc32c_of_excluding(&out, BLOCK_FOOTER_CRC_OFFSET..BLOCK_FOOTER_CRC_OFFSET + 4)?;
        write_u32(&mut out, BLOCK_FOOTER_CRC_OFFSET, crc);
        Ok(out)
    }

    /// Parse and validate footer.
    pub fn from_bytes(input: &[u8; BLOCK_FOOTER_BYTES]) -> Result<Self> {
        if read_u32(input, 0) != DCS_BLOCK_FOOTER_MAGIC {
            return Err(DcqError::InvalidFixed {
                field: "block_footer.magic",
                expected: DCS_BLOCK_FOOTER_MAGIC as u64,
                actual: read_u32(input, 0) as u64,
            });
        }
        if read_u16(input, 4) != DCS_BLOCK_FOOTER_VERSION {
            return Err(DcqError::InvalidFixed {
                field: "block_footer.version",
                expected: DCS_BLOCK_FOOTER_VERSION as u64,
                actual: read_u16(input, 4) as u64,
            });
        }
        if read_u16(input, 6) != BLOCK_FOOTER_BYTES as u16 {
            return Err(DcqError::InvalidFixed {
                field: "block_footer.footer_len",
                expected: BLOCK_FOOTER_BYTES as u64,
                actual: read_u16(input, 6) as u64,
            });
        }
        if read_u64(input, 24) != 0 || read_u64(input, 32) != 0 || read_u64(input, 40) != 0 {
            return Err(DcqError::NonZeroPadding {
                field: "block_footer.reserved",
            });
        }
        let observed_crc = read_u32(input, BLOCK_FOOTER_CRC_OFFSET);
        let expected_crc =
            crc32c_of_excluding(input, BLOCK_FOOTER_CRC_OFFSET..BLOCK_FOOTER_CRC_OFFSET + 4)?;
        if observed_crc != expected_crc {
            return Err(DcqError::CrcMismatch {
                field: "block_footer.footer_crc32c",
                expected: expected_crc,
                actual: observed_crc,
            });
        }

        Ok(Self {
            block_bytes_total_copy: read_u32(input, 8),
            record_count_copy: read_u32(input, 12),
            block_crc32c: read_u32(input, 16),
        })
    }
}

/// DCS record header (8 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    /// Payload length in bytes.
    pub record_len_bytes: u32,
}

impl RecordHeader {
    /// Serialize record header.
    pub fn to_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        write_u32(&mut out, 0, self.record_len_bytes);
        write_u16(&mut out, 4, 0);
        write_u16(&mut out, 6, 0);
        out
    }

    /// Parse and validate record header.
    pub fn from_bytes(input: &[u8; 8]) -> Result<Self> {
        if read_u16(input, 4) != 0 || read_u16(input, 6) != 0 {
            return Err(DcqError::NonZeroPadding {
                field: "record_header.flags_reserved",
            });
        }
        Ok(Self {
            record_len_bytes: read_u32(input, 0),
        })
    }

    /// Compute aligned record stride.
    pub fn stride_bytes(self) -> usize {
        crate::constants::align_up(8 + self.record_len_bytes as usize, RECORD_ALIGN_BYTES)
    }
}

/// Segment footer (64 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentFooter {
    /// Segment id.
    pub segment_id: u64,
    /// Total record count in segment.
    pub record_count: u64,
    /// NORMALIZED_DBN record count.
    pub data_record_count: u64,
    /// Bytes committed at seal.
    pub bytes_committed: u64,
    /// Max inclusive NORMALIZED_DBN candidate sequence or `DCQ_U64_UNDEF`.
    pub candidate_seq_max: u64,
}

impl SegmentFooter {
    /// Serialize footer.
    pub fn to_bytes(&self) -> Result<[u8; SEGMENT_FOOTER_BYTES]> {
        let mut out = [0u8; SEGMENT_FOOTER_BYTES];
        write_u32(&mut out, 0, DCS_SEGMENT_FOOTER_MAGIC);
        write_u16(&mut out, 4, DCS_SEGMENT_FOOTER_VERSION);
        write_u16(&mut out, 6, SEGMENT_FOOTER_BYTES as u16);
        write_u64(&mut out, 8, self.segment_id);
        write_u64(&mut out, 16, self.record_count);
        write_u64(&mut out, 24, self.data_record_count);
        write_u64(&mut out, 32, self.bytes_committed);
        write_u64(&mut out, 40, self.candidate_seq_max);
        write_u32(&mut out, 52, 0);
        write_u64(&mut out, 56, 0);
        let crc = crc32c_of_excluding(
            &out,
            SEGMENT_FOOTER_CRC_OFFSET..SEGMENT_FOOTER_CRC_OFFSET + 4,
        )?;
        write_u32(&mut out, SEGMENT_FOOTER_CRC_OFFSET, crc);
        Ok(out)
    }

    /// Parse footer.
    pub fn from_bytes(input: &[u8; SEGMENT_FOOTER_BYTES]) -> Result<Self> {
        if read_u32(input, 0) != DCS_SEGMENT_FOOTER_MAGIC {
            return Err(DcqError::InvalidFixed {
                field: "segment_footer.magic",
                expected: DCS_SEGMENT_FOOTER_MAGIC as u64,
                actual: read_u32(input, 0) as u64,
            });
        }
        if read_u16(input, 4) != DCS_SEGMENT_FOOTER_VERSION {
            return Err(DcqError::InvalidFixed {
                field: "segment_footer.version",
                expected: DCS_SEGMENT_FOOTER_VERSION as u64,
                actual: read_u16(input, 4) as u64,
            });
        }
        if read_u16(input, 6) != SEGMENT_FOOTER_BYTES as u16 {
            return Err(DcqError::InvalidFixed {
                field: "segment_footer.footer_len",
                expected: SEGMENT_FOOTER_BYTES as u64,
                actual: read_u16(input, 6) as u64,
            });
        }
        if read_u32(input, 52) != 0 || read_u64(input, 56) != 0 {
            return Err(DcqError::NonZeroPadding {
                field: "segment_footer.reserved",
            });
        }
        let observed_crc = read_u32(input, SEGMENT_FOOTER_CRC_OFFSET);
        let expected_crc = crc32c_of_excluding(
            input,
            SEGMENT_FOOTER_CRC_OFFSET..SEGMENT_FOOTER_CRC_OFFSET + 4,
        )?;
        if observed_crc != expected_crc {
            return Err(DcqError::CrcMismatch {
                field: "segment_footer.footer_crc32c",
                expected: expected_crc,
                actual: observed_crc,
            });
        }
        Ok(Self {
            segment_id: read_u64(input, 8),
            record_count: read_u64(input, 16),
            data_record_count: read_u64(input, 24),
            bytes_committed: read_u64(input, 32),
            candidate_seq_max: read_u64(input, 40),
        })
    }
}
