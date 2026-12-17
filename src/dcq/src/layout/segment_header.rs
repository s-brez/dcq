use super::*;

/// SegmentHeader (fixed 4096 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentHeader {
    /// Tier kind.
    pub dcq_kind: DcqKind,
    /// Segment file id (48-bit).
    pub file_id: u64,
    /// Segment generation (16-bit).
    pub segment_gen: u16,
    /// Segment lifecycle state.
    pub segment_state: SegmentState,
    /// Segment id, encoded as `(file_id << 16) | segment_gen`.
    pub segment_id: u64,
    /// Creation timestamp (ns).
    pub created_ns: u64,
    /// Segment capacity in bytes.
    pub capacity_bytes: u64,
    /// Committed end bytes hint.
    pub committed_end_bytes: u64,
    /// Identity tuple.
    pub identity: DcqIdentity,
    /// Stream-identity partition hash.
    pub stream_identity_hash: [u8; 32],
}

/// Inputs for [`SegmentHeader::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentHeaderInput {
    /// Tier kind.
    pub dcq_kind: DcqKind,
    /// Segment file id (48-bit).
    pub file_id: u64,
    /// Segment generation (16-bit).
    pub segment_gen: u16,
    /// Segment lifecycle state.
    pub segment_state: SegmentState,
    /// Creation timestamp (ns).
    pub created_ns: u64,
    /// Segment capacity in bytes.
    pub capacity_bytes: u64,
    /// Committed end bytes hint.
    pub committed_end_bytes: u64,
    /// Identity tuple.
    pub identity: DcqIdentity,
}

impl SegmentHeader {
    /// Compute the checksum during setup, while a standby still has its original header.
    pub(crate) fn active_crc(&self) -> u32 {
        let mut header = self.clone();
        header.segment_state = SegmentState::Active;
        read_u32(&header.to_bytes(), SEGMENT_HEADER_CRC_OFFSET)
    }

    /// The owner checked every byte of this generation before selecting it.
    pub(crate) fn publish_active(mapping: &mut [u8], crc: u32) {
        write_u16(mapping, 26, SegmentState::Active as u16);
        write_u32(mapping, SEGMENT_HEADER_CRC_OFFSET, crc);
    }

    /// Construct a validated segment header.
    pub fn new(input: SegmentHeaderInput) -> Result<Self> {
        let SegmentHeaderInput {
            dcq_kind,
            file_id,
            segment_gen,
            segment_state,
            created_ns,
            capacity_bytes,
            committed_end_bytes,
            identity,
        } = input;
        if file_id > FILE_ID_MAX {
            return Err(DcqError::SegmentIdInvariant("file_id exceeds 48 bits"));
        }
        if capacity_bytes < (DATA_START + SEGMENT_FOOTER_BYTES) as u64 {
            return Err(DcqError::InvalidFormat(
                "capacity_bytes",
                "must be >= DATA_START + SEGMENT_FOOTER_BYTES",
            ));
        }
        if committed_end_bytes < DATA_START as u64
            || committed_end_bytes > capacity_bytes - SEGMENT_FOOTER_BYTES as u64
        {
            return Err(DcqError::InvalidFormat(
                "committed_end_bytes",
                "must be within [DATA_START, capacity_bytes - SEGMENT_FOOTER_BYTES]",
            ));
        }
        validate_state_committed_end(segment_state, committed_end_bytes)?;
        let segment_id = segment_id(file_id, segment_gen)?;
        let stream_identity_hash = stream_identity_hash(
            &identity.subject,
            &identity.payload_lineage_id,
            &identity.normalization_profile_id,
        );
        Ok(Self {
            dcq_kind,
            file_id,
            segment_gen,
            segment_state,
            segment_id,
            created_ns,
            capacity_bytes,
            committed_end_bytes,
            identity,
            stream_identity_hash,
        })
    }

    /// Validate header identity invariants.
    pub fn validate_segment_identity(&self) -> Result<()> {
        if self.file_id > FILE_ID_MAX {
            return Err(DcqError::SegmentIdInvariant("file_id exceeds 48 bits"));
        }
        let expected_id = segment_id(self.file_id, self.segment_gen)?;
        if self.segment_id != expected_id {
            return Err(DcqError::SegmentIdInvariant(
                "segment_id must equal (file_id << 16) | segment_gen",
            ));
        }
        let expected_hash = stream_identity_hash(
            &self.identity.subject,
            &self.identity.payload_lineage_id,
            &self.identity.normalization_profile_id,
        );
        if self.stream_identity_hash != expected_hash {
            return Err(DcqError::InvalidBinary("stream_identity_hash mismatch"));
        }
        Ok(())
    }

    /// Serialize to the fixed 4096-byte layout.
    pub fn to_bytes(&self) -> [u8; SEGMENT_HEADER_BYTES] {
        let mut out = [0u8; SEGMENT_HEADER_BYTES];
        write_u32(&mut out, 0, DCS_SEGMENT_HEADER_MAGIC);
        write_u16(&mut out, 4, DCS_SEGMENT_HEADER_VERSION);
        write_u16(&mut out, 6, SEGMENT_HEADER_BYTES as u16);
        out[8..12].copy_from_slice(&DCS_LAYOUT_KIND);
        out[12] = self.dcq_kind as u8;
        write_u64(&mut out, 16, self.file_id);
        write_u16(&mut out, 24, self.segment_gen);
        write_u16(&mut out, 26, self.segment_state as u16);
        write_u64(&mut out, 32, self.segment_id);
        write_u64(&mut out, 40, self.created_ns);
        write_u64(&mut out, 48, self.capacity_bytes);
        write_u64(&mut out, 56, self.committed_end_bytes);

        write_identity(&mut out, 64, 72, 128, self.identity.node_id.as_bytes());
        write_identity(&mut out, 66, 200, 128, self.identity.subject.as_bytes());
        write_identity(
            &mut out,
            68,
            328,
            240,
            self.identity.payload_lineage_id.as_bytes(),
        );
        write_identity(
            &mut out,
            70,
            568,
            240,
            self.identity.normalization_profile_id.as_bytes(),
        );
        out[808..840].copy_from_slice(&self.stream_identity_hash);

        let crc = crc32c_of_excluding(
            &out,
            SEGMENT_HEADER_CRC_OFFSET..SEGMENT_HEADER_CRC_OFFSET + 4,
        )
        .expect("segment header crc range is valid");
        write_u32(&mut out, SEGMENT_HEADER_CRC_OFFSET, crc);
        out
    }

    /// Parse and validate a fixed 4096-byte segment header.
    pub fn from_bytes(input: &[u8; SEGMENT_HEADER_BYTES]) -> Result<Self> {
        if read_u32(input, 0) != DCS_SEGMENT_HEADER_MAGIC {
            return Err(DcqError::InvalidFixed {
                field: "segment_header.magic",
                expected: DCS_SEGMENT_HEADER_MAGIC as u64,
                actual: read_u32(input, 0) as u64,
            });
        }
        if read_u16(input, 4) != DCS_SEGMENT_HEADER_VERSION {
            return Err(DcqError::InvalidFixed {
                field: "segment_header.version",
                expected: DCS_SEGMENT_HEADER_VERSION as u64,
                actual: read_u16(input, 4) as u64,
            });
        }
        if read_u16(input, 6) != SEGMENT_HEADER_BYTES as u16 {
            return Err(DcqError::InvalidFixed {
                field: "segment_header.header_len",
                expected: SEGMENT_HEADER_BYTES as u64,
                actual: read_u16(input, 6) as u64,
            });
        }
        if input[8..12] != DCS_LAYOUT_KIND {
            return Err(DcqError::InvalidBinary("layout_kind must be DCS"));
        }

        let observed_crc = read_u32(input, SEGMENT_HEADER_CRC_OFFSET);
        let expected_crc = crc32c_of_excluding(
            input,
            SEGMENT_HEADER_CRC_OFFSET..SEGMENT_HEADER_CRC_OFFSET + 4,
        )?;
        if observed_crc != expected_crc {
            return Err(DcqError::CrcMismatch {
                field: "segment_header.header_crc32c",
                expected: expected_crc,
                actual: observed_crc,
            });
        }

        if input[SEGMENT_HEADER_RESERVED_START..SEGMENT_HEADER_CRC_OFFSET]
            .iter()
            .any(|b| *b != 0)
        {
            return Err(DcqError::NonZeroPadding {
                field: "segment_header.reserved",
            });
        }

        let dcq_kind = match input[12] {
            0 => DcqKind::Raw,
            1 => DcqKind::Candidate,
            2 => DcqKind::Quarantine,
            _ => {
                return Err(DcqError::InvalidFormat(
                    "dcq_kind",
                    "unsupported enum value",
                ));
            }
        };

        let file_id = read_u64(input, 16);
        let segment_gen = read_u16(input, 24);
        let segment_state = SegmentState::from_u16(read_u16(input, 26))?;
        let segment_id = read_u64(input, 32);
        let created_ns = read_u64(input, 40);
        let capacity_bytes = read_u64(input, 48);
        let committed_end_bytes = read_u64(input, 56);

        let node_id = read_identity(input, 64, 72, 128, "node_id")?;
        let subject = read_identity(input, 66, 200, 128, "subject")?;
        let payload_lineage_id = read_identity(input, 68, 328, 240, "payload_lineage_id")?;
        let normalization_profile_id =
            read_identity(input, 70, 568, 240, "normalization_profile_id")?;
        let identity = DcqIdentity::new(
            node_id,
            subject,
            payload_lineage_id,
            normalization_profile_id,
        )?;

        let mut stream_identity_hash = [0u8; 32];
        stream_identity_hash.copy_from_slice(&input[808..840]);

        let header = Self {
            dcq_kind,
            file_id,
            segment_gen,
            segment_state,
            segment_id,
            created_ns,
            capacity_bytes,
            committed_end_bytes,
            identity,
            stream_identity_hash,
        };
        header.validate_segment_identity()?;
        if committed_end_bytes < DATA_START as u64
            || committed_end_bytes > capacity_bytes.saturating_sub(SEGMENT_FOOTER_BYTES as u64)
        {
            return Err(DcqError::InvalidFormat(
                "committed_end_bytes",
                "must be within [DATA_START, capacity_bytes - SEGMENT_FOOTER_BYTES]",
            ));
        }
        validate_state_committed_end(segment_state, committed_end_bytes)?;
        Ok(header)
    }
}
