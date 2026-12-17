//! Recovery scan and corruption classification helpers.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::checkpoint::{
    decode_checkpoint_snapshot_valid_entries, decode_publisher_checkpoint_payload,
    decode_raw_terminal_checkpoint_payload, resolve_allowed_checkpoint_tailer_ids,
    resolve_required_checkpoint_tailer_ids, validate_required_tailer_ids, CheckpointEntry,
    REQUIRED_TAILER_IDS_V1, TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL,
    TAILER_ID_REPLAY_INDEX_HINT,
};
use crate::constants::{
    align_up, BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES, COMMIT_MARKER_SLOT_BYTES, DATA_START,
    DCS_RECORD_HEADER_BYTES, RECORD_ALIGN_BYTES,
};
use crate::crc32c::crc32c_of;
use crate::error::{DcqError, Result};
use crate::identity::DcqKind;
use crate::layout::{
    BlockFooter, BlockHeader, CommitMarker, RecordHeader, RecordKind, SegmentHeader, SegmentState,
};
use crate::lifecycle::{read_segment_header, scan_partition_segments};
use crate::marker::read_commit_marker_slots;
use crate::segment::extract_file_id;
use memmap2::{Mmap, MmapOptions};
#[cfg(unix)]
use nix::fcntl::{posix_fadvise, PosixFadviseAdvice};

const DEFAULT_MAX_UNCOMMITTED_BYTES_RESOLVED: u64 = 256 * 1024 * 1024;
const DEFAULT_BLOCK_BYTES_TOTAL_MAX: u64 = 128 * 1024;
const DEFAULT_PAGE_SIZE: u64 = 4096;
const DEFAULT_REPLAY_RECOVERY_SCAN_BYTES_MAX: u64 = 256 * 1024 * 1024;
const DEFAULT_REPLAY_INDEX_CHECKPOINT_REQUIRED: bool = true;
const DEFAULT_STARTUP_SCAN_WINDOW_BYTES: u64 = 0;
const DEFAULT_STARTUP_SCAN_PIPELINE_DEPTH: u32 = 1;

/// Stop condition checked between inventory entries and scanned blocks.
#[derive(Debug, Clone)]
pub enum RecoveryScanLimit {
    /// Keep the caller's original absolute deadline.
    Deadline(Instant),
    /// Interrupt live read-only replay when the sender starts its cut.
    BeforeSenderCut(std::sync::Arc<std::sync::OnceLock<Instant>>),
}

impl From<Instant> for RecoveryScanLimit {
    fn from(value: Instant) -> Self {
        Self::Deadline(value)
    }
}

pub(crate) fn check_scan_limit(limit: Option<&RecoveryScanLimit>) -> Result<()> {
    match limit {
        Some(RecoveryScanLimit::Deadline(end)) => check_recovery_deadline(Some(*end)),
        Some(RecoveryScanLimit::BeforeSenderCut(cut)) if cut.get().is_some() => {
            Err(DcqError::RawReplayCut)
        }
        _ => Ok(()),
    }
}

pub(crate) fn check_recovery_deadline(deadline: Option<Instant>) -> Result<()> {
    if deadline.is_some_and(|limit| Instant::now() >= limit) {
        return Err(DcqError::FailClosed("read-only recovery deadline elapsed"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReplayIndexCheckpointHint {
    replay_index_checkpoint_end_bytes_at_emit: u64,
    replay_index_checkpoint_candidate_disposition_seq_next: u64,
    replay_index_checkpoint_replay_seq: u64,
    replay_index_checkpoint_group_id_at_emit: u64,
    replay_index_checkpoint_record_crc32c: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplaySeedSource {
    Hint,
    Scan,
    PartitionFloor,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CorruptionStatePolicy {
    Persist,
    ReadOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryCursorInput {
    Initial,
    Exact(RecoveryCursorFloor),
    RetainedHorizon {
        committed_candidate_seq: u64,
        committed_replay_seq_end: u64,
    },
}

#[derive(Debug)]
struct RecoveryScanOutcome {
    result: RecoveryScanResult,
    cursor_floor: Option<RecoveryCursorFloor>,
}

/// Replay reconstruction seed source in recovery audit traces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryReplaySeed {
    /// Replay reconstruction started from CommitMarker hint entry.
    Hint,
    /// Replay reconstruction started from a scan-discovered checkpoint.
    Scan,
    /// Replay reconstruction started from validated preceding partition state.
    PartitionFloor,
    /// Replay reconstruction started from `DATA_START`.
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReplaySeed {
    source: ReplaySeedSource,
    start_offset: u64,
    candidate_disposition_seq_next: u64,
    replay_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ReplayTruth {
    candidate_disposition_seq_next: u64,
    committed_replay_seq_next: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct CommittedScanResult {
    validated_end: u64,
    committed_candidate_seq: u64,
    raw_record_range: Option<std::ops::Range<u64>>,
    replay_index_checkpoints: Vec<ReplayIndexCheckpointHint>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedBlockMeta {
    block_end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TailScanOutcome {
    scan_validated_end: u64,
    first_failure_offset: Option<u64>,
    pipeline_hints_degraded: bool,
}

#[cold]
#[inline(never)]
fn tail_scan_fail_closed_bound_error() -> DcqError {
    DcqError::HardStop("tail scan bound is before scan start")
}

#[cold]
#[inline(never)]
fn tail_scan_complete(scan_validated_end: u64, pipeline_hints_degraded: bool) -> TailScanOutcome {
    TailScanOutcome {
        scan_validated_end,
        first_failure_offset: None,
        pipeline_hints_degraded,
    }
}

#[cold]
#[inline(never)]
fn tail_scan_corruption_at(
    scan_validated_end: u64,
    pipeline_hints_degraded: bool,
) -> TailScanOutcome {
    TailScanOutcome {
        scan_validated_end,
        first_failure_offset: Some(scan_validated_end),
        pipeline_hints_degraded,
    }
}

#[cold]
#[inline(never)]
fn committed_corruption_hard_stop(
    segment_path: &Path,
    header: &SegmentHeader,
    hard_stop_message: &'static str,
    corruption_state_policy: CorruptionStatePolicy,
) -> DcqError {
    if corruption_state_policy == CorruptionStatePolicy::ReadOnly {
        return DcqError::HardStop(hard_stop_message);
    }
    if persist_segment_corrupt_checksum_state(segment_path, header).is_err() {
        return DcqError::HardStop("recovery failed to persist CORRUPT_CHECKSUM segment state");
    }
    DcqError::HardStop(hard_stop_message)
}

#[cold]
#[inline(never)]
fn persist_corrupt_state_on_hard_stop(
    segment_path: &Path,
    header: &SegmentHeader,
    err: DcqError,
    corruption_state_policy: CorruptionStatePolicy,
) -> DcqError {
    match err {
        DcqError::HardStop(message) => {
            committed_corruption_hard_stop(segment_path, header, message, corruption_state_policy)
        }
        other => other,
    }
}

#[cold]
#[inline(never)]
fn persist_segment_corrupt_checksum_state(
    segment_path: &Path,
    header: &SegmentHeader,
) -> Result<()> {
    if header.segment_state == SegmentState::CorruptChecksum {
        return Ok(());
    }

    let mut updated = header.clone();
    updated.segment_state = SegmentState::CorruptChecksum;
    let header_bytes = updated.to_bytes();

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(segment_path)
        .map_err(|_| DcqError::HardStop("recovery failed to open segment for corruption state"))?;
    file.seek(SeekFrom::Start(0)).map_err(|_| {
        DcqError::HardStop("recovery failed to seek segment header for corruption state")
    })?;
    file.write_all(&header_bytes).map_err(|_| {
        DcqError::HardStop("recovery failed to write CORRUPT_CHECKSUM segment header state")
    })?;
    file.sync_all().map_err(|_| {
        DcqError::HardStop("recovery failed to fsync CORRUPT_CHECKSUM segment header state")
    })?;
    Ok(())
}

include!("recovery/public_types.rs");

include!("recovery/scan_config.rs");

include!("recovery/segment_recovery.rs");

include!("recovery/committed_scan.rs");

include!("recovery/tail_scan_and_hints.rs");

include!("recovery/record_validation.rs");

mod candidate_partition;
pub use candidate_partition::{
    inspect_candidate_partition_replay_chain, inspect_candidate_partition_replay_chain_until,
    inspect_recovery_sequence_floor, inspect_recovery_sequence_floor_until,
    newest_parseable_commit_marker, rebuild_recovery_sequence_floor,
    recover_candidate_partition_chain, recover_candidate_partition_chain_from_inventory,
    recover_candidate_partition_replay_chain, recovered_runtime_durability_state,
    CandidateRecoveryChain, CandidateRecoverySegment, CandidateReplayRecoveryChain,
};
