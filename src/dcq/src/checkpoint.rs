//! CommitMarker checkpoint snapshot helpers.

use std::collections::BTreeMap;

use crate::constants::{DATA_START, DCS_COMMIT_MARKER_ENTRY_BYTES};
use crate::crc32c::crc32c_of;
use crate::error::{DcqError, Result};
use crate::layout::CommitMarker;

const CHECKPOINT_ENTRY_PAYLOAD_MAX: usize = 256;
const CHECKPOINT_ENTRY_RESERVED_TAIL_BYTES: usize = 24;
const CHECKPOINT_PAYLOAD_WORD_BYTES: usize = 8;
const CHECKPOINT_PAYLOAD_WORDS: usize =
    CHECKPOINT_ENTRY_PAYLOAD_MAX / CHECKPOINT_PAYLOAD_WORD_BYTES;
const PUBLISHER_CHECKPOINT_PAYLOAD_BYTES_V1: usize = 16;
const RAW_TERMINAL_CHECKPOINT_PAYLOAD_BYTES_V1: usize = 8;
const DCS_COMMIT_MARKER_HEADER_LEN: usize = 64;
const DCS_COMMIT_MARKER_SLOT_BYTES: usize = 4096;
const DCS_MAX_CHECKPOINT_ENTRY_COUNT: usize = (DCS_COMMIT_MARKER_SLOT_BYTES
    - DCS_COMMIT_MARKER_HEADER_LEN)
    / DCS_COMMIT_MARKER_ENTRY_BYTES as usize;
const DCS_MAX_CHECKPOINT_SNAPSHOT_BYTES: usize =
    DCS_COMMIT_MARKER_SLOT_BYTES - DCS_COMMIT_MARKER_HEADER_LEN;
const CHECKPOINT_REGISTRY_TRY_LOCK_SPINS: usize = 4096;

/// Supported tailer IDs for v1 snapshot publication.
pub const SUPPORTED_TAILER_IDS_V1: [u32; 3] = [
    TAILER_ID_PUBLISHER,
    TAILER_ID_RAW_TERMINAL,
    TAILER_ID_REPLAY_INDEX_HINT,
];

/// Mandatory publisher tailer checkpoint id.
pub const TAILER_ID_PUBLISHER: u32 = 1;
/// Mandatory raw-terminal tailer checkpoint id.
pub const TAILER_ID_RAW_TERMINAL: u32 = 2;
/// Optional replay index checkpoint hint tailer id.
pub const TAILER_ID_REPLAY_INDEX_HINT: u32 = 3;
/// Required tailer ids for v1 committed checkpoints.
pub const REQUIRED_TAILER_IDS_V1: [u32; 2] = [TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL];

/// Parsed checkpoint entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointEntry {
    /// Tailer id.
    pub tailer_id: u32,
    /// Reserved flags (must be zero for DCS).
    pub flags: u32,
    /// Tailer-local epoch.
    pub epoch: u64,
    /// Tailer-local monotonic sequence.
    pub seq: u64,
    /// End bytes at emit.
    pub end_bytes_at_emit: u64,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

/// Encoded checkpoint snapshot metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointSnapshotEncoding {
    /// Serialized bytes per entry.
    pub checkpoint_entry_bytes: u32,
    /// Number of serialized entries.
    pub checkpoint_entry_count: u32,
    /// Serialized snapshot length in bytes.
    pub checkpoint_snapshot_len: usize,
}

/// Decoded publisher checkpoint payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublisherCheckpointPayload {
    /// Last accepted downstream epoch.
    pub downstream_epoch: u64,
    /// Accepted replay sequence next used as the effective replay cursor.
    pub accepted_replay_seq_next: u64,
}

/// Encode publisher checkpoint payload `(downstream_epoch, accepted_replay_seq_next)` for v1.
pub fn encode_publisher_checkpoint_payload(
    downstream_epoch: u64,
    accepted_replay_seq_next: u64,
) -> [u8; 16] {
    let mut out = [0u8; PUBLISHER_CHECKPOINT_PAYLOAD_BYTES_V1];
    out[0..8].copy_from_slice(&downstream_epoch.to_le_bytes());
    out[8..16].copy_from_slice(&accepted_replay_seq_next.to_le_bytes());
    out
}

/// Decode publisher checkpoint payload for v1.
pub fn decode_publisher_checkpoint_payload(payload: &[u8]) -> Option<PublisherCheckpointPayload> {
    if payload.len() != PUBLISHER_CHECKPOINT_PAYLOAD_BYTES_V1 {
        return None;
    }
    Some(PublisherCheckpointPayload {
        downstream_epoch: u64::from_le_bytes(payload[0..8].try_into().expect("u64")),
        accepted_replay_seq_next: u64::from_le_bytes(payload[8..16].try_into().expect("u64")),
    })
}

/// Encode raw-terminal checkpoint payload `raw_disposition_seq_next` for v1.
pub fn encode_raw_terminal_checkpoint_payload(raw_disposition_seq_next: u64) -> [u8; 8] {
    raw_disposition_seq_next.to_le_bytes()
}

/// Decode raw-terminal checkpoint payload for v1.
pub fn decode_raw_terminal_checkpoint_payload(payload: &[u8]) -> Option<u64> {
    if payload.len() != RAW_TERMINAL_CHECKPOINT_PAYLOAD_BYTES_V1 {
        return None;
    }
    Some(u64::from_le_bytes(payload[0..8].try_into().expect("u64")))
}

/// Encode checkpoint entries into marker snapshot bytes.
pub fn encode_checkpoint_snapshot(entries: &[CheckpointEntry]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(entries.len() * DCS_COMMIT_MARKER_ENTRY_BYTES as usize);
    for entry in entries {
        if entry.flags != 0 {
            return Err(DcqError::InvalidFormat(
                "checkpoint_entry.flags",
                "must be zero for DCS",
            ));
        }
        if entry.payload.len() > CHECKPOINT_ENTRY_PAYLOAD_MAX {
            return Err(DcqError::InvalidFormat(
                "checkpoint_payload_len",
                "payload exceeds entry payload cap",
            ));
        }
        let mut slot = vec![0u8; DCS_COMMIT_MARKER_ENTRY_BYTES as usize];
        slot[0..4].copy_from_slice(&entry.tailer_id.to_le_bytes());
        slot[4..8].copy_from_slice(&entry.flags.to_le_bytes());
        slot[8..16].copy_from_slice(&entry.epoch.to_le_bytes());
        slot[16..24].copy_from_slice(&entry.seq.to_le_bytes());
        slot[24..32].copy_from_slice(&entry.end_bytes_at_emit.to_le_bytes());
        slot[32..34].copy_from_slice(&(entry.payload.len() as u16).to_le_bytes());
        // [34..36] reserved16 = 0
        slot[40..40 + entry.payload.len()].copy_from_slice(&entry.payload);
        // [40 + payload_len .. 296] zero tail padding
        // [296..320] reserved tail bytes are zero by initialization
        crate::failpoints::maybe_fail("CP-010")?;
        slot[36..40].copy_from_slice(&crc32c_of(&entry.payload).to_le_bytes());
        out.extend_from_slice(&slot);
    }
    Ok(out)
}

/// Decode checkpoint entries from marker snapshot bytes.
pub fn decode_checkpoint_snapshot(snapshot: &[u8]) -> Result<Vec<CheckpointEntry>> {
    decode_checkpoint_snapshot_internal(snapshot, false)
}

/// Decode and keep only valid checkpoint entries from marker snapshot bytes.
///
/// Invalid entries are skipped per-entry while preserving fail-closed framing
/// checks at snapshot level.
pub fn decode_checkpoint_snapshot_valid_entries(snapshot: &[u8]) -> Result<Vec<CheckpointEntry>> {
    decode_checkpoint_snapshot_internal(snapshot, true)
}

fn decode_checkpoint_snapshot_internal(
    snapshot: &[u8],
    lenient: bool,
) -> Result<Vec<CheckpointEntry>> {
    if !snapshot
        .len()
        .is_multiple_of(DCS_COMMIT_MARKER_ENTRY_BYTES as usize)
    {
        return Err(DcqError::InvalidFormat(
            "checkpoint_snapshot",
            "length must be a multiple of checkpoint_entry_bytes",
        ));
    }
    let mut out = Vec::new();
    for chunk in snapshot.chunks_exact(DCS_COMMIT_MARKER_ENTRY_BYTES as usize) {
        let flags = u32::from_le_bytes(chunk[4..8].try_into().expect("u32"));
        if flags != 0 {
            if lenient {
                continue;
            }
            return Err(DcqError::NonZeroPadding {
                field: "checkpoint_entry.flags",
            });
        }
        let reserved16 = u16::from_le_bytes(chunk[34..36].try_into().expect("u16"));
        if reserved16 != 0 {
            if lenient {
                continue;
            }
            return Err(DcqError::NonZeroPadding {
                field: "checkpoint_entry.reserved16",
            });
        }
        let payload_len = u16::from_le_bytes(chunk[32..34].try_into().expect("u16")) as usize;
        if payload_len > CHECKPOINT_ENTRY_PAYLOAD_MAX {
            if lenient {
                continue;
            }
            return Err(DcqError::InvalidFormat(
                "checkpoint_payload_len",
                "payload exceeds entry payload cap",
            ));
        }
        let payload = chunk[40..40 + payload_len].to_vec();
        let payload_crc = u32::from_le_bytes(chunk[36..40].try_into().expect("u32"));
        if crc32c_of(&payload) != payload_crc {
            if lenient {
                continue;
            }
            return Err(DcqError::CrcMismatch {
                field: "checkpoint_entry.payload_crc32c",
                expected: crc32c_of(&payload),
                actual: payload_crc,
            });
        }
        if chunk[40 + payload_len..40 + CHECKPOINT_ENTRY_PAYLOAD_MAX]
            .iter()
            .any(|byte| *byte != 0)
        {
            if lenient {
                continue;
            }
            return Err(DcqError::NonZeroPadding {
                field: "checkpoint_entry.payload_tail",
            });
        }
        if chunk[40 + CHECKPOINT_ENTRY_PAYLOAD_MAX
            ..40 + CHECKPOINT_ENTRY_PAYLOAD_MAX + CHECKPOINT_ENTRY_RESERVED_TAIL_BYTES]
            .iter()
            .any(|byte| *byte != 0)
        {
            if lenient {
                continue;
            }
            return Err(DcqError::NonZeroPadding {
                field: "checkpoint_entry.reserved_tail",
            });
        }
        out.push(CheckpointEntry {
            tailer_id: u32::from_le_bytes(chunk[0..4].try_into().expect("u32")),
            flags,
            epoch: u64::from_le_bytes(chunk[8..16].try_into().expect("u64")),
            seq: u64::from_le_bytes(chunk[16..24].try_into().expect("u64")),
            end_bytes_at_emit: u64::from_le_bytes(chunk[24..32].try_into().expect("u64")),
            payload,
        });
    }
    Ok(out)
}

/// Write entries into a commit marker.
pub fn write_checkpoint_entries(
    marker: &mut CommitMarker,
    entries: &[CheckpointEntry],
) -> Result<()> {
    marker.checkpoint_entry_bytes = DCS_COMMIT_MARKER_ENTRY_BYTES;
    marker.checkpoint_entry_count = entries.len() as u32;
    marker.checkpoint_snapshot = encode_checkpoint_snapshot(entries)?;
    Ok(())
}

/// Write pre-encoded checkpoint snapshot bytes into a commit marker.
pub fn write_checkpoint_snapshot_bytes(
    marker: &mut CommitMarker,
    encoding: CheckpointSnapshotEncoding,
    snapshot_bytes: &[u8],
) -> Result<()> {
    if encoding.checkpoint_entry_bytes != DCS_COMMIT_MARKER_ENTRY_BYTES {
        return Err(DcqError::InvalidFormat(
            "checkpoint_entry_bytes",
            "must be 320 for DCS",
        ));
    }
    if encoding.checkpoint_snapshot_len
        != (encoding.checkpoint_entry_count as usize)
            .saturating_mul(DCS_COMMIT_MARKER_ENTRY_BYTES as usize)
    {
        return Err(DcqError::InvalidFormat(
            "checkpoint_snapshot_len",
            "must equal checkpoint_entry_count * checkpoint_entry_bytes",
        ));
    }
    if encoding.checkpoint_snapshot_len > DCS_MAX_CHECKPOINT_SNAPSHOT_BYTES {
        return Err(DcqError::TooLong {
            field: "checkpoint_snapshot",
            len: encoding.checkpoint_snapshot_len,
            max: DCS_MAX_CHECKPOINT_SNAPSHOT_BYTES,
        });
    }
    if snapshot_bytes.len() < encoding.checkpoint_snapshot_len {
        return Err(DcqError::InvalidFormat(
            "checkpoint_snapshot",
            "encoded snapshot bytes shorter than declared snapshot length",
        ));
    }

    marker.checkpoint_entry_bytes = encoding.checkpoint_entry_bytes;
    marker.checkpoint_entry_count = encoding.checkpoint_entry_count;
    marker.checkpoint_snapshot.clear();
    marker
        .checkpoint_snapshot
        .reserve(encoding.checkpoint_snapshot_len);
    marker
        .checkpoint_snapshot
        .extend_from_slice(&snapshot_bytes[..encoding.checkpoint_snapshot_len]);
    Ok(())
}

/// Ensure required tailer IDs are present in checkpoint snapshot.
pub fn validate_required_tailer_ids(
    entries: &[CheckpointEntry],
    required_tailer_ids: &[u32],
) -> Result<()> {
    for tailer_id in required_tailer_ids {
        if !entries.iter().any(|entry| entry.tailer_id == *tailer_id) {
            return Err(DcqError::FailClosed(
                "checkpoint snapshot missing required tailer id",
            ));
        }
    }
    Ok(())
}

fn dedup_tailer_ids(ids: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(ids.len());
    for tailer_id in ids {
        if !out.contains(tailer_id) {
            out.push(*tailer_id);
        }
    }
    out
}

/// Resolve required committed tailer ids.
///
/// This always enforces v1 mandatory tailers (`publisher`, `raw_terminal`)
/// and appends any profile-required tailers.
pub fn resolve_required_checkpoint_tailer_ids(
    profile_required_tailer_ids: &[u32],
) -> Result<Vec<u32>> {
    if profile_required_tailer_ids.contains(&0) {
        return Err(DcqError::FailClosed(
            "checkpoint tailer_id must be non-zero",
        ));
    }
    let mut required = REQUIRED_TAILER_IDS_V1.to_vec();
    for tailer_id in dedup_tailer_ids(profile_required_tailer_ids) {
        if !required.contains(&tailer_id) {
            required.push(tailer_id);
        }
    }
    Ok(required)
}

/// Resolve allowed checkpoint tailer ids for snapshot validation.
///
/// Allowed ids are the v1 supported set plus any profile-required ids.
pub fn resolve_allowed_checkpoint_tailer_ids(
    profile_required_tailer_ids: &[u32],
) -> Result<Vec<u32>> {
    let required = resolve_required_checkpoint_tailer_ids(profile_required_tailer_ids)?;
    let mut allowed = SUPPORTED_TAILER_IDS_V1.to_vec();
    for tailer_id in required {
        if !allowed.contains(&tailer_id) {
            allowed.push(tailer_id);
        }
    }
    Ok(allowed)
}

mod state;

#[cfg(test)]
pub(crate) use state::encode_checkpoint_entry_slot;
#[cfg(test)]
use state::{load_segment_checkpoint_states, segment_checkpoint_states, TailerCheckpointState};
pub use state::{
    register_tailer_checkpoint_state, register_tailer_checkpoint_state_with_allowed_tailer_ids,
    snapshot_tailer_checkpoint_entries,
    snapshot_tailer_checkpoint_entries_with_required_tailer_ids,
    snapshot_tailer_checkpoint_snapshot_bytes_with_required_tailer_ids,
    TailerCheckpointStateHandle,
};

fn validate_required_payload_schemas(entries: &[CheckpointEntry]) -> Result<()> {
    let publisher = entries
        .iter()
        .find(|entry| entry.tailer_id == TAILER_ID_PUBLISHER)
        .ok_or(DcqError::HardStop(
            "required publisher checkpoint missing from snapshot",
        ))?;
    if decode_publisher_checkpoint_payload(&publisher.payload).is_none() {
        return Err(DcqError::HardStop(
            "publisher checkpoint payload schema invalid",
        ));
    }

    let raw_terminal = entries
        .iter()
        .find(|entry| entry.tailer_id == TAILER_ID_RAW_TERMINAL)
        .ok_or(DcqError::HardStop(
            "required raw_terminal checkpoint missing from snapshot",
        ))?;
    if decode_raw_terminal_checkpoint_payload(&raw_terminal.payload).is_none() {
        return Err(DcqError::HardStop(
            "raw_terminal checkpoint payload schema invalid",
        ));
    }
    Ok(())
}

fn select_newest_snapshot_entries(
    marker: &CommitMarker,
    entries: &[CheckpointEntry],
    allowed_tailer_ids: &[u32],
) -> Result<BTreeMap<u32, CheckpointEntry>> {
    let mut newest_by_tailer: BTreeMap<u32, CheckpointEntry> = BTreeMap::new();
    for entry in entries {
        if !allowed_tailer_ids.contains(&entry.tailer_id) {
            return Err(DcqError::HardStop(
                "checkpoint snapshot contains unsupported tailer_id",
            ));
        }
        if entry.end_bytes_at_emit > marker.committed_end_bytes {
            return Err(DcqError::HardStop(
                "required checkpoint end_bytes_at_emit exceeds committed_end_bytes",
            ));
        }
        let replace = newest_by_tailer
            .get(&entry.tailer_id)
            .map(|current| (entry.epoch, entry.seq) > (current.epoch, current.seq))
            .unwrap_or(true);
        if replace {
            newest_by_tailer.insert(entry.tailer_id, entry.clone());
        }
    }
    Ok(newest_by_tailer)
}

/// Validate checkpoint snapshot contents for one commit marker publication.
pub fn validate_marker_checkpoint_snapshot(marker: &CommitMarker) -> Result<()> {
    validate_marker_checkpoint_snapshot_with_required_tailer_ids(marker, &REQUIRED_TAILER_IDS_V1)
}

/// Validate checkpoint snapshot contents for one commit marker publication
/// with profile-required committed tailer IDs.
pub fn validate_marker_checkpoint_snapshot_with_required_tailer_ids(
    marker: &CommitMarker,
    profile_required_tailer_ids: &[u32],
) -> Result<()> {
    let required_tailer_ids = resolve_required_checkpoint_tailer_ids(profile_required_tailer_ids)?;
    let allowed_tailer_ids = resolve_allowed_checkpoint_tailer_ids(profile_required_tailer_ids)?;
    if marker.checkpoint_entry_count == 0 || marker.checkpoint_snapshot.is_empty() {
        if marker.committed_group_id == 0 && marker.committed_end_bytes == DATA_START as u64 {
            return Ok(());
        }
        return Err(DcqError::HardStop(
            "checkpoint snapshot missing required committed tailers",
        ));
    }

    if marker.checkpoint_entry_count < required_tailer_ids.len() as u32 {
        return Err(DcqError::HardStop(
            "checkpoint_entry_count too small for required committed tailers",
        ));
    }

    let decoded_entries = decode_checkpoint_snapshot(&marker.checkpoint_snapshot)?;
    let newest_entries =
        select_newest_snapshot_entries(marker, &decoded_entries, &allowed_tailer_ids)?;
    let entries: Vec<CheckpointEntry> = newest_entries.values().cloned().collect();
    validate_required_tailer_ids(&entries, &required_tailer_ids)?;
    validate_required_payload_schemas(&entries)?;
    Ok(())
}

#[cfg(test)]
mod tests;
