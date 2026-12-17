//! Durable Capture Segment (DCS) layout constants for DCQ.

/// Segment header size in bytes.
pub const SEGMENT_HEADER_BYTES: usize = 4096;
/// Commit marker region size in bytes (two slots).
pub const COMMIT_MARKER_REGION_BYTES: usize = 8192;
/// One commit marker slot size in bytes.
pub const COMMIT_MARKER_SLOT_BYTES: usize = 4096;
/// Segment footer size in bytes.
pub const SEGMENT_FOOTER_BYTES: usize = 64;
/// Commit block header size in bytes.
pub const BLOCK_HEADER_BYTES: usize = 64;
/// Commit block footer size in bytes.
pub const BLOCK_FOOTER_BYTES: usize = 48;
/// Record header size for DCS records in bytes.
pub const DCS_RECORD_HEADER_BYTES: usize = 8;
/// Record alignment in bytes.
pub const RECORD_ALIGN_BYTES: usize = 8;
/// Quarantine prefix bytes (`frame_or_raw_len_bytes` + `diag_len_bytes`).
pub const QUAR_PREFIX_BYTES: usize = 8;
/// Quarantine diagnostics header size.
pub const DIAG_HEADER_BYTES: usize = 32;
/// Start offset for segment data blocks.
pub const DATA_START: usize = SEGMENT_HEADER_BYTES + COMMIT_MARKER_REGION_BYTES;

/// Undefined `u64` sentinel.
pub const DCQ_U64_UNDEF: u64 = u64::MAX;
/// Undefined `u32` sentinel.
pub const DCQ_U32_UNDEF: u32 = u32::MAX;

/// Stable DCS format version stored in all DCS structure headers.
pub const DCS_FORMAT_VERSION: u16 = 1;
/// Mandatory segment layout kind.
pub const DCS_LAYOUT_KIND: [u8; 4] = *b"DCS\0";

/// Segment header magic used by this implementation.
pub const DCS_SEGMENT_HEADER_MAGIC: u32 = u32::from_le_bytes(*b"DCSH");
/// Segment header version.
pub const DCS_SEGMENT_HEADER_VERSION: u16 = DCS_FORMAT_VERSION;

/// Commit marker magic.
pub const DCS_COMMIT_MARKER_MAGIC: u32 = u32::from_le_bytes(*b"DCMK");
/// Commit marker version.
pub const DCS_COMMIT_MARKER_VERSION: u16 = DCS_FORMAT_VERSION;
/// Commit marker header length field value.
pub const COMMIT_MARKER_HEADER_LEN: u16 = 64;
/// Commit marker checkpoint entry bytes.
pub const DCS_COMMIT_MARKER_ENTRY_BYTES: u32 = 320;
/// Commit marker CRC32C field offset within one slot.
pub const COMMIT_MARKER_CRC32C_OFFSET: usize = 44;

/// Block header magic.
pub const DCS_BLOCK_HEADER_MAGIC: u32 = u32::from_le_bytes(*b"DCBH");
/// Block header version.
pub const DCS_BLOCK_HEADER_VERSION: u16 = DCS_FORMAT_VERSION;
/// Block footer magic.
pub const DCS_BLOCK_FOOTER_MAGIC: u32 = u32::from_le_bytes(*b"DCBF");
/// Block footer version.
pub const DCS_BLOCK_FOOTER_VERSION: u16 = DCS_FORMAT_VERSION;
/// Segment footer magic.
pub const DCS_SEGMENT_FOOTER_MAGIC: u32 = u32::from_le_bytes(*b"DCSF");
/// Segment footer version.
pub const DCS_SEGMENT_FOOTER_VERSION: u16 = DCS_FORMAT_VERSION;

/// Maximum file id value (48 bits).
pub const FILE_ID_MAX: u64 = (1u64 << 48) - 1;

/// Align `value` up to `align`.
pub const fn align_up(value: usize, align: usize) -> usize {
    debug_assert!(align > 0);
    if align == 0 {
        return value;
    }
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value + (align - rem)
    }
}
