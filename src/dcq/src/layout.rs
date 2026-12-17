//! DCS on-disk layout types.

use crate::constants::{
    BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES, COMMIT_MARKER_CRC32C_OFFSET, COMMIT_MARKER_HEADER_LEN,
    COMMIT_MARKER_SLOT_BYTES, DATA_START, DCS_BLOCK_FOOTER_MAGIC, DCS_BLOCK_FOOTER_VERSION,
    DCS_BLOCK_HEADER_MAGIC, DCS_BLOCK_HEADER_VERSION, DCS_COMMIT_MARKER_ENTRY_BYTES,
    DCS_COMMIT_MARKER_MAGIC, DCS_COMMIT_MARKER_VERSION, DCS_LAYOUT_KIND, DCS_SEGMENT_FOOTER_MAGIC,
    DCS_SEGMENT_FOOTER_VERSION, DCS_SEGMENT_HEADER_MAGIC, DCS_SEGMENT_HEADER_VERSION, FILE_ID_MAX,
    RECORD_ALIGN_BYTES, SEGMENT_FOOTER_BYTES, SEGMENT_HEADER_BYTES,
};
use crate::crc32c::crc32c_of_excluding;
use crate::error::{DcqError, Result};
use crate::identity::{stream_identity_hash, DcqIdentity, DcqKind};
use crate::segment::segment_id;

const SEGMENT_HEADER_CRC_OFFSET: usize = SEGMENT_HEADER_BYTES - 4;
const SEGMENT_HEADER_RESERVED_START: usize = 840;

const COMMIT_MARKER_FIXED_BYTES: usize = COMMIT_MARKER_HEADER_LEN as usize;

const BLOCK_HEADER_CRC_OFFSET: usize = 48;
const BLOCK_FOOTER_CRC_OFFSET: usize = 20;
const SEGMENT_FOOTER_CRC_OFFSET: usize = 48;

/// Segment lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum SegmentState {
    /// Segment is free/recyclable.
    Free = 0,
    /// Segment is prepared and not active.
    Prepared = 1,
    /// Segment is currently active.
    Active = 2,
    /// Segment seal publication is in progress and is not reclaimable.
    Sealing = 7,
    /// Segment is sealed with a durable, validated SegmentFooter.
    Sealed = 3,
    /// Segment was pruned.
    Pruned = 4,
    /// Segment invalidated due to upstream gap.
    InvalidatedGap = 5,
    /// Segment marked corrupt due to checksum mismatch.
    CorruptChecksum = 6,
}

impl SegmentState {
    fn from_u16(value: u16) -> Result<Self> {
        match value {
            0 => Ok(Self::Free),
            1 => Ok(Self::Prepared),
            2 => Ok(Self::Active),
            3 => Ok(Self::Sealed),
            4 => Ok(Self::Pruned),
            5 => Ok(Self::InvalidatedGap),
            6 => Ok(Self::CorruptChecksum),
            7 => Ok(Self::Sealing),
            _ => Err(DcqError::InvalidFormat(
                "segment_state",
                "unsupported enum value",
            )),
        }
    }
}

fn validate_state_committed_end(
    segment_state: SegmentState,
    committed_end_bytes: u64,
) -> Result<()> {
    if matches!(segment_state, SegmentState::Free | SegmentState::Prepared)
        && committed_end_bytes != DATA_START as u64
    {
        return Err(DcqError::InvalidFormat(
            "committed_end_bytes",
            "FREE/PREPARED segments must use DATA_START committed_end_bytes",
        ));
    }
    Ok(())
}

/// Record kind values for DCS block headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum RecordKind {
    /// Normalized DBN frame.
    NormalizedDbn = 0,
    /// Raw ingress bytes.
    RawCapture = 1,
    /// ReplayAdmission metadata.
    ReplayAdmitRange = 2,
    /// Exclude metadata.
    ReplayExcludeRange = 3,
    /// Quarantined raw bytes.
    QuarRaw = 4,
    /// Quarantined DBN bytes.
    QuarDbn = 5,
    /// Replay index checkpoint metadata.
    ReplayIndexCheckpoint = 6,
}

impl RecordKind {
    fn from_u16(value: u16) -> Result<Self> {
        match value {
            0 => Ok(Self::NormalizedDbn),
            1 => Ok(Self::RawCapture),
            2 => Ok(Self::ReplayAdmitRange),
            3 => Ok(Self::ReplayExcludeRange),
            4 => Ok(Self::QuarRaw),
            5 => Ok(Self::QuarDbn),
            6 => Ok(Self::ReplayIndexCheckpoint),
            _ => Err(DcqError::InvalidFormat(
                "record_kind",
                "unsupported enum value",
            )),
        }
    }
}

mod block;
mod commit_marker;
mod segment_header;

pub use block::{BlockFooter, BlockHeader, RecordHeader, SegmentFooter};
pub use commit_marker::CommitMarker;
pub use segment_header::{SegmentHeader, SegmentHeaderInput};

fn write_identity(out: &mut [u8], len_offset: usize, bytes_offset: usize, cap: usize, src: &[u8]) {
    write_u16(out, len_offset, src.len() as u16);
    out[bytes_offset..bytes_offset + src.len()].copy_from_slice(src);
    // Remaining bytes are already zero because the output buffer is zero-initialized.
    debug_assert!(src.len() <= cap);
}

fn read_identity(
    input: &[u8],
    len_offset: usize,
    bytes_offset: usize,
    cap: usize,
    field: &'static str,
) -> Result<String> {
    let len = read_u16(input, len_offset) as usize;
    if len == 0 && (field == "node_id" || field == "subject") {
        return Err(DcqError::Empty(field));
    }
    if len > cap {
        return Err(DcqError::TooLong {
            field,
            len,
            max: cap,
        });
    }
    if input[bytes_offset + len..bytes_offset + cap]
        .iter()
        .any(|b| *b != 0)
    {
        return Err(DcqError::NonZeroPadding {
            field: "segment_header.identity_padding",
        });
    }
    let raw = &input[bytes_offset..bytes_offset + len];
    let parsed = std::str::from_utf8(raw).map_err(|_| DcqError::Utf8(field))?;
    Ok(parsed.to_string())
}

fn write_u16(out: &mut [u8], offset: usize, value: u16) {
    out[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(out: &mut [u8], offset: usize, value: u64) {
    out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn read_u16(input: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(input[offset..offset + 2].try_into().expect("slice length"))
}

fn read_u32(input: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(input[offset..offset + 4].try_into().expect("slice length"))
}

fn read_u64(input: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(input[offset..offset + 8].try_into().expect("slice length"))
}
