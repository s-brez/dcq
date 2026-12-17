use super::*;

/// CommitMarker DCS slot (4096 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitMarker {
    /// Commit group id.
    pub committed_group_id: u64,
    /// Committed byte end.
    pub committed_end_bytes: u64,
    /// Exclusive committed candidate-record sequence.
    pub committed_candidate_seq: u64,
    /// Exclusive committed replay sequence.
    pub committed_replay_seq_next: u64,
    /// CRC32C of last committed block.
    pub last_unit_crc32c: u32,
    /// Checkpoint entry bytes (DCS requires 320).
    pub checkpoint_entry_bytes: u32,
    /// Checkpoint entry count.
    pub checkpoint_entry_count: u32,
    /// Checkpoint snapshot payload.
    pub checkpoint_snapshot: Vec<u8>,
}

impl CommitMarker {
    /// Build the reference slot without entering a marker publication failpoint.
    pub(crate) fn initial_slot_bytes() -> Result<[u8; COMMIT_MARKER_SLOT_BYTES]> {
        let mut bytes = Self::empty().to_bytes_without_marker_crc_internal()?;
        let crc = Self::marker_crc32c(&bytes)?;
        write_u32(&mut bytes, COMMIT_MARKER_CRC32C_OFFSET, crc);
        Ok(bytes)
    }

    /// Create the required empty marker for FREE/PREPARED segments.
    pub fn empty() -> Self {
        Self {
            committed_group_id: 0,
            committed_end_bytes: DATA_START as u64,
            committed_candidate_seq: 0,
            committed_replay_seq_next: 0,
            last_unit_crc32c: 0,
            checkpoint_entry_bytes: DCS_COMMIT_MARKER_ENTRY_BYTES,
            checkpoint_entry_count: 0,
            checkpoint_snapshot: Vec::new(),
        }
    }

    /// Return active slot index (`committed_group_id & 1`).
    pub const fn slot_index(&self) -> usize {
        (self.committed_group_id & 1) as usize
    }

    /// Serialize marker slot.
    pub fn to_bytes(&self) -> Result<[u8; COMMIT_MARKER_SLOT_BYTES]> {
        let mut out = self.to_bytes_without_marker_crc_internal()?;
        crate::failpoints::maybe_fail("CP-001")?;
        let crc = Self::marker_crc32c(&out)?;
        write_u32(&mut out, COMMIT_MARKER_CRC32C_OFFSET, crc);
        crate::failpoints::maybe_fail("CP-002")?;
        Ok(out)
    }

    /// Serialize marker slot with a zeroed CRC field.
    pub fn to_bytes_without_marker_crc(&self) -> Result<[u8; COMMIT_MARKER_SLOT_BYTES]> {
        self.to_bytes_without_marker_crc_internal()
    }

    /// Compute marker CRC32C over a slot image excluding its CRC field.
    pub fn marker_crc32c(slot: &[u8; COMMIT_MARKER_SLOT_BYTES]) -> Result<u32> {
        crc32c_of_excluding(
            slot,
            COMMIT_MARKER_CRC32C_OFFSET..COMMIT_MARKER_CRC32C_OFFSET + 4,
        )
    }

    fn to_bytes_without_marker_crc_internal(&self) -> Result<[u8; COMMIT_MARKER_SLOT_BYTES]> {
        if self.checkpoint_entry_bytes != DCS_COMMIT_MARKER_ENTRY_BYTES {
            return Err(DcqError::InvalidFormat(
                "checkpoint_entry_bytes",
                "must be 320 for DCS",
            ));
        }
        if self.checkpoint_snapshot.len() > COMMIT_MARKER_SLOT_BYTES - COMMIT_MARKER_FIXED_BYTES {
            return Err(DcqError::TooLong {
                field: "checkpoint_snapshot",
                len: self.checkpoint_snapshot.len(),
                max: COMMIT_MARKER_SLOT_BYTES - COMMIT_MARKER_FIXED_BYTES,
            });
        }
        if self.checkpoint_entry_count > 0 {
            let expected = (self.checkpoint_entry_count as usize)
                .saturating_mul(self.checkpoint_entry_bytes as usize);
            if expected != self.checkpoint_snapshot.len() {
                return Err(DcqError::InvalidFormat(
                    "checkpoint_snapshot_len",
                    "must equal checkpoint_entry_count * checkpoint_entry_bytes",
                ));
            }
        }

        let mut out = [0u8; COMMIT_MARKER_SLOT_BYTES];
        write_u32(&mut out, 0, DCS_COMMIT_MARKER_MAGIC);
        write_u16(&mut out, 4, DCS_COMMIT_MARKER_VERSION);
        write_u16(&mut out, 6, COMMIT_MARKER_HEADER_LEN);
        write_u64(&mut out, 8, self.committed_group_id);
        write_u64(&mut out, 16, self.committed_end_bytes);
        write_u64(&mut out, 24, self.committed_candidate_seq);
        write_u64(&mut out, 32, self.committed_replay_seq_next);
        write_u32(&mut out, 40, self.last_unit_crc32c);
        write_u32(&mut out, 48, self.checkpoint_entry_bytes);
        write_u32(&mut out, 52, self.checkpoint_entry_count);
        write_u32(&mut out, 56, self.checkpoint_snapshot.len() as u32);
        write_u32(&mut out, 60, 0);
        out[COMMIT_MARKER_FIXED_BYTES..COMMIT_MARKER_FIXED_BYTES + self.checkpoint_snapshot.len()]
            .copy_from_slice(&self.checkpoint_snapshot);
        Ok(out)
    }

    /// Parse marker slot and validate CRC/padding.
    pub fn from_bytes(input: &[u8; COMMIT_MARKER_SLOT_BYTES]) -> Result<Self> {
        if read_u32(input, 0) != DCS_COMMIT_MARKER_MAGIC {
            return Err(DcqError::InvalidFixed {
                field: "commit_marker.magic",
                expected: DCS_COMMIT_MARKER_MAGIC as u64,
                actual: read_u32(input, 0) as u64,
            });
        }
        if read_u16(input, 4) != DCS_COMMIT_MARKER_VERSION {
            return Err(DcqError::InvalidFixed {
                field: "commit_marker.version",
                expected: DCS_COMMIT_MARKER_VERSION as u64,
                actual: read_u16(input, 4) as u64,
            });
        }
        if read_u16(input, 6) != COMMIT_MARKER_HEADER_LEN {
            return Err(DcqError::InvalidFixed {
                field: "commit_marker.header_len",
                expected: COMMIT_MARKER_HEADER_LEN as u64,
                actual: read_u16(input, 6) as u64,
            });
        }
        let observed_crc = read_u32(input, COMMIT_MARKER_CRC32C_OFFSET);
        let expected_crc = Self::marker_crc32c(input)?;
        if observed_crc != expected_crc {
            return Err(DcqError::CrcMismatch {
                field: "commit_marker.marker_crc32c",
                expected: expected_crc,
                actual: observed_crc,
            });
        }
        if read_u32(input, 60) != 0 {
            return Err(DcqError::NonZeroPadding {
                field: "commit_marker.reserved",
            });
        }

        let checkpoint_entry_bytes = read_u32(input, 48);
        if checkpoint_entry_bytes != DCS_COMMIT_MARKER_ENTRY_BYTES {
            return Err(DcqError::InvalidFormat(
                "checkpoint_entry_bytes",
                "must be 320 for DCS",
            ));
        }
        let checkpoint_entry_count = read_u32(input, 52);
        let checkpoint_snapshot_len = read_u32(input, 56) as usize;
        if checkpoint_snapshot_len > COMMIT_MARKER_SLOT_BYTES - COMMIT_MARKER_FIXED_BYTES {
            return Err(DcqError::TooLong {
                field: "checkpoint_snapshot",
                len: checkpoint_snapshot_len,
                max: COMMIT_MARKER_SLOT_BYTES - COMMIT_MARKER_FIXED_BYTES,
            });
        }
        if checkpoint_entry_count > 0 {
            let expected =
                (checkpoint_entry_count as usize).saturating_mul(checkpoint_entry_bytes as usize);
            if expected != checkpoint_snapshot_len {
                return Err(DcqError::InvalidFormat(
                    "checkpoint_snapshot_len",
                    "must equal checkpoint_entry_count * checkpoint_entry_bytes",
                ));
            }
        }
        if input[COMMIT_MARKER_FIXED_BYTES + checkpoint_snapshot_len..]
            .iter()
            .any(|b| *b != 0)
        {
            return Err(DcqError::NonZeroPadding {
                field: "commit_marker.checkpoint_snapshot_tail",
            });
        }

        let snapshot = input
            [COMMIT_MARKER_FIXED_BYTES..COMMIT_MARKER_FIXED_BYTES + checkpoint_snapshot_len]
            .to_vec();
        Ok(Self {
            committed_group_id: read_u64(input, 8),
            committed_end_bytes: read_u64(input, 16),
            committed_candidate_seq: read_u64(input, 24),
            committed_replay_seq_next: read_u64(input, 32),
            last_unit_crc32c: read_u32(input, 40),
            checkpoint_entry_bytes,
            checkpoint_entry_count,
            checkpoint_snapshot: snapshot,
        })
    }
}
