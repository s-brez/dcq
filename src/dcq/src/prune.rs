//! Prune eligibility and durable replay-index helpers.

#[cfg(target_os = "linux")]
mod extents;
#[cfg(target_os = "linux")]
pub use extents::inspect_retained_file_backing;
#[cfg(target_os = "linux")]
pub(crate) use extents::locked_pruned_extent_bytes;
#[cfg(target_os = "linux")]
pub(crate) use extents::mapped_data_bytes;

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::constants::{DATA_START, SEGMENT_FOOTER_BYTES};
use crate::crc32c::crc32c_of;
use crate::error::{DcqError, Result};
use crate::identity::DcqKind;
use crate::layout::{SegmentHeader, SegmentState};
use crate::lifecycle::mutation::{
    lock_segment_file, read_locked_segment_header, try_lock_segment_file,
};

/// Result of an idempotent physical deallocation attempt for a pruned segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrunedSegmentDeallocation {
    /// Whether this platform and filesystem support bounded hole punching.
    pub supported: bool,
    /// Physical allocation released by this call, when measurable.
    pub deallocated_bytes: u64,
}

/// Deallocate a certified file prefix while preserving logical append offsets.
///
/// The caller owns the durable certificate that makes the prefix
/// reconstructible and MUST persist it before invoking this primitive.
pub fn deallocate_certified_file_prefix(file: &File, prefix_len: u64) -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        if prefix_len == 0 {
            return Ok(true);
        }
        let prefix_len = i64::try_from(prefix_len).map_err(|_| {
            DcqError::InvalidFormat("deallocation length", "must fit i64 for fallocate")
        })?;
        let flags = nix::fcntl::FallocateFlags::FALLOC_FL_PUNCH_HOLE
            | nix::fcntl::FallocateFlags::FALLOC_FL_KEEP_SIZE;
        match nix::fcntl::fallocate(file.as_raw_fd(), flags, 0, prefix_len) {
            Ok(()) => Ok(true),
            Err(
                nix::errno::Errno::ENOSYS
                | nix::errno::Errno::EOPNOTSUPP
                | nix::errno::Errno::EINVAL,
            ) => Ok(false),
            Err(_) => Err(DcqError::HardStop(
                "certified file prefix deallocation failed",
            )),
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, prefix_len);
        Ok(false)
    }
}

/// Physically deallocate the data region of a durably pruned segment.
///
/// The segment's logical length, header, commit-marker region, and immutable
/// segment footer remain unchanged. Preserving the footer lets recovery derive
/// a pruned prefix after a crash between the durable prune transition and a
/// higher-level floor-log append. Unsupported platforms and filesystems return
/// a successful no-op; callers retain the same logical reclamation semantics
/// either way.
pub fn deallocate_pruned_segment_data(path: &Path) -> Result<PrunedSegmentDeallocation> {
    let mut file = try_lock_segment_file(path)?.ok_or(DcqError::FailClosed(
        "physical deallocation deferred while segment mutation is in progress",
    ))?;
    let header = read_locked_segment_header(&mut file)?;
    deallocate_locked_pruned_segment_data(&file, &header)
}

/// Deallocate only the pruned generation observed by the maintenance inventory.
/// A busy file or a later generation defers work without authorizing reclamation.
/// Invalid headers, identity regression and a non-pruned matching generation fail closed.
pub fn deallocate_pruned_segment_generation(
    path: &Path,
    expected_segment_id: u64,
) -> Result<Option<PrunedSegmentDeallocation>> {
    let Some((file, header)) = lock_observed_pruned_generation(path, expected_segment_id)? else {
        return Ok(None);
    };
    deallocate_locked_pruned_segment_data(&file, &header).map(Some)
}

/// Measure allocated bytes reusable by the exact pruned generation.
/// Busy or recycled files grant no capacity credit. Unsupported platforms return zero.
pub fn pruned_segment_reusable_bytes(path: &Path, expected_segment_id: u64) -> Result<u64> {
    let Some((file, header)) = lock_observed_pruned_generation(path, expected_segment_id)? else {
        return Ok(0);
    };
    #[cfg(target_os = "linux")]
    {
        locked_pruned_extent_bytes(&file, &header)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, header);
        Ok(0)
    }
}

fn lock_observed_pruned_generation(
    path: &Path,
    expected_segment_id: u64,
) -> Result<Option<(File, SegmentHeader)>> {
    let Some(mut file) = try_lock_segment_file(path)? else {
        return Ok(None);
    };
    // The old inventory may refer to an inode now serving a new generation.
    // A mapped activation updates state and CRC without taking this lock.
    let header =
        crate::lifecycle::retry_cold_header(None, || read_locked_segment_header(&mut file))?;
    if header.segment_id != expected_segment_id {
        if header.file_id == expected_segment_id >> 16 && header.segment_id > expected_segment_id {
            return Ok(None);
        }
        return Err(DcqError::FailClosed(
            "physical deallocation observed an unexpected segment identity",
        ));
    }
    if header.segment_state != SegmentState::Pruned {
        return Err(DcqError::FailClosed(
            "observed pruned generation is no longer durably pruned",
        ));
    }
    Ok(Some((file, header)))
}

fn deallocate_locked_pruned_segment_data(
    file: &File,
    header: &SegmentHeader,
) -> Result<PrunedSegmentDeallocation> {
    if header.segment_state != SegmentState::Pruned {
        return Err(DcqError::FailClosed(
            "physical deallocation requires a durably pruned segment",
        ));
    }
    if header.capacity_bytes <= DATA_START as u64 {
        return Err(DcqError::InvalidFormat(
            "capacity_bytes",
            "must exceed the segment metadata region",
        ));
    }

    if file.metadata()?.len() != header.capacity_bytes {
        return Err(DcqError::FailClosed(
            "segment file length must equal capacity before physical deallocation",
        ));
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;

        let allocated_before = file.metadata()?.blocks().saturating_mul(512);
        if allocated_before <= DATA_START as u64 {
            return Ok(PrunedSegmentDeallocation {
                supported: true,
                deallocated_bytes: 0,
            });
        }

        let footer_end = header
            .committed_end_bytes
            .checked_add(SEGMENT_FOOTER_BYTES as u64)
            .ok_or(DcqError::InvalidFormat(
                "committed_end_bytes",
                "footer end must not overflow",
            ))?;
        if header.committed_end_bytes < DATA_START as u64 || footer_end > header.capacity_bytes {
            return Err(DcqError::FailClosed(
                "pruned segment footer range is outside segment capacity",
            ));
        }
        let ranges = [
            (
                DATA_START as u64,
                header.committed_end_bytes - DATA_START as u64,
            ),
            (footer_end, header.capacity_bytes - footer_end),
        ];
        let flags = nix::fcntl::FallocateFlags::FALLOC_FL_PUNCH_HOLE
            | nix::fcntl::FallocateFlags::FALLOC_FL_KEEP_SIZE;
        let mut punched_any_range = false;
        for (offset, length) in ranges {
            if length == 0 {
                continue;
            }
            let offset = i64::try_from(offset).map_err(|_| {
                DcqError::InvalidFormat("deallocation offset", "must fit i64 for fallocate")
            })?;
            let length = i64::try_from(length).map_err(|_| {
                DcqError::InvalidFormat("deallocation length", "must fit i64 for fallocate")
            })?;
            match nix::fcntl::fallocate(file.as_raw_fd(), flags, offset, length) {
                Ok(()) => punched_any_range = true,
                Err(
                    nix::errno::Errno::ENOSYS
                    | nix::errno::Errno::EOPNOTSUPP
                    | nix::errno::Errno::EINVAL,
                ) if !punched_any_range => {
                    return Ok(PrunedSegmentDeallocation {
                        supported: false,
                        deallocated_bytes: 0,
                    });
                }
                Err(_) => {
                    return Err(DcqError::HardStop(
                        "segment data deallocation failed for pruned segment",
                    ));
                }
            }
        }
        let allocated_after = file.metadata()?.blocks().saturating_mul(512);
        Ok(PrunedSegmentDeallocation {
            supported: true,
            deallocated_bytes: allocated_before.saturating_sub(allocated_after),
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        Ok(PrunedSegmentDeallocation {
            supported: false,
            deallocated_bytes: 0,
        })
    }
}

/// Durably transition one validated sealed segment to `Pruned`, then release
/// its data allocation where the filesystem supports bounded hole punching.
///
/// The caller owns retention eligibility and MUST establish the applicable
/// durable cursor/index proof before calling this primitive. This function
/// independently revalidates the sealed footer and is idempotent after the
/// durable `Pruned` transition.
pub fn mark_validated_sealed_segment_pruned(path: &Path) -> Result<PrunedSegmentDeallocation> {
    validate_pruner_batch_policy(PrunerBatchInput {
        transition_count: 1,
        metadata_barrier_enabled: false,
        metadata_barrier_only: false,
        directory_ops_outside_header_barrier: false,
    })?;
    let mut file = lock_segment_file(path)?;
    let header = read_locked_segment_header(&mut file)?;
    if header.segment_state == SegmentState::Pruned {
        return deallocate_locked_pruned_segment_data(&file, &header);
    }
    if header.segment_state != SegmentState::Sealed {
        return Err(DcqError::FailClosed(
            "durable prune transition requires a sealed or already-pruned segment",
        ));
    }
    let footer = crate::lifecycle::read_retained_segment_footer(path, &header)?;
    if header.dcq_kind == DcqKind::Raw {
        crate::recovery::validate_raw_terminal_before_prune(path, &mut file, &footer)?;
    }
    let updated = crate::layout::SegmentHeader::new(crate::layout::SegmentHeaderInput {
        dcq_kind: header.dcq_kind,
        file_id: header.file_id,
        segment_gen: header.segment_gen,
        segment_state: SegmentState::Pruned,
        created_ns: header.created_ns,
        capacity_bytes: header.capacity_bytes,
        committed_end_bytes: header.committed_end_bytes,
        identity: header.identity.clone(),
    })?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&updated.to_bytes())?;
    crate::sync_storage_metadata(&file, path, false)?;
    crate::barrier::mark_segment_header_writeback_dirty(path)?;
    crate::lifecycle::validate_segment_state_transition_durable(
        SegmentState::Pruned,
        true,
        true,
        false,
    )?;
    deallocate_locked_pruned_segment_data(&file, &updated)
}

const INDEX_ENTRY_BYTES: usize = 88; // 11 x u64
const INDEX_ENTRY_VERSION_V1: u64 = 1;
const INDEX_FLAG_SEALED: u64 = 1 << 0;
const INDEX_FLAG_INVALIDATED_GAP: u64 = 1 << 1;
const INDEX_FLAG_CORRUPT_CHECKSUM: u64 = 1 << 2;
const INDEX_FLAGS_ALLOWED_MASK: u64 =
    INDEX_FLAG_SEALED | INDEX_FLAG_INVALIDATED_GAP | INDEX_FLAG_CORRUPT_CHECKSUM;

/// Replay-candidate index entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayCandidateIndexEntry {
    /// Entry version (`1` for v1).
    pub entry_version: u64,
    /// Segment file id.
    pub file_id: u64,
    /// Segment generation.
    pub segment_gen: u64,
    /// Segment id.
    pub segment_id: u64,
    /// Candidate sequence start (inclusive).
    pub candidate_seq_start: u64,
    /// Candidate sequence end (exclusive).
    pub candidate_seq_end: u64,
    /// Replay sequence end (exclusive).
    pub replay_seq_end: u64,
    /// Sealed committed end bytes.
    pub sealed_end_bytes: u64,
    /// Segment creation timestamp in ns.
    pub created_ns: u64,
    /// Segment finalized timestamp in ns.
    pub finalized_ns: u64,
    /// Flags (bit0=sealed, bit1=invalidated_gap, bit2=corrupt_checksum).
    pub flags: u64,
}

impl ReplayCandidateIndexEntry {
    fn to_payload(self) -> [u8; INDEX_ENTRY_BYTES] {
        let mut payload = [0u8; INDEX_ENTRY_BYTES];
        payload[0..8].copy_from_slice(&self.entry_version.to_le_bytes());
        payload[8..16].copy_from_slice(&self.file_id.to_le_bytes());
        payload[16..24].copy_from_slice(&self.segment_gen.to_le_bytes());
        payload[24..32].copy_from_slice(&self.segment_id.to_le_bytes());
        payload[32..40].copy_from_slice(&self.candidate_seq_start.to_le_bytes());
        payload[40..48].copy_from_slice(&self.candidate_seq_end.to_le_bytes());
        payload[48..56].copy_from_slice(&self.replay_seq_end.to_le_bytes());
        payload[56..64].copy_from_slice(&self.sealed_end_bytes.to_le_bytes());
        payload[64..72].copy_from_slice(&self.created_ns.to_le_bytes());
        payload[72..80].copy_from_slice(&self.finalized_ns.to_le_bytes());
        payload[80..88].copy_from_slice(&self.flags.to_le_bytes());
        payload
    }

    fn from_payload(payload: &[u8]) -> Self {
        Self {
            entry_version: u64::from_le_bytes(payload[0..8].try_into().expect("u64")),
            file_id: u64::from_le_bytes(payload[8..16].try_into().expect("u64")),
            segment_gen: u64::from_le_bytes(payload[16..24].try_into().expect("u64")),
            segment_id: u64::from_le_bytes(payload[24..32].try_into().expect("u64")),
            candidate_seq_start: u64::from_le_bytes(payload[32..40].try_into().expect("u64")),
            candidate_seq_end: u64::from_le_bytes(payload[40..48].try_into().expect("u64")),
            replay_seq_end: u64::from_le_bytes(payload[48..56].try_into().expect("u64")),
            sealed_end_bytes: u64::from_le_bytes(payload[56..64].try_into().expect("u64")),
            created_ns: u64::from_le_bytes(payload[64..72].try_into().expect("u64")),
            finalized_ns: u64::from_le_bytes(payload[72..80].try_into().expect("u64")),
            flags: u64::from_le_bytes(payload[80..88].try_into().expect("u64")),
        }
    }

    fn validate(self) -> Result<()> {
        if self.entry_version != INDEX_ENTRY_VERSION_V1 {
            return Err(DcqError::InvalidFormat(
                "replay_candidate_index.entry_version",
                "must be 1 for v1",
            ));
        }
        if self.candidate_seq_end < self.candidate_seq_start {
            return Err(DcqError::InvalidFormat(
                "replay_candidate_index.candidate_seq_end",
                "must be >= candidate_seq_start",
            ));
        }
        if self.flags & !INDEX_FLAGS_ALLOWED_MASK != 0 {
            return Err(DcqError::InvalidFormat(
                "replay_candidate_index.flags",
                "contains unknown bits",
            ));
        }
        Ok(())
    }
}

/// Append one durable index entry to `replay_candidate_index.v1.log`.
pub fn append_replay_candidate_index_entry(
    path: &Path,
    entry: ReplayCandidateIndexEntry,
) -> Result<()> {
    entry.validate()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let payload = entry.to_payload();
    let crc = crc32c_of(&payload);

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(&(INDEX_ENTRY_BYTES as u32).to_le_bytes())?;
    file.write_all(&payload)?;
    file.write_all(&crc.to_le_bytes())?;
    crate::failpoints::maybe_fail("CP-015")?;
    crate::sync_storage_metadata(&file, path, false)?;
    Ok(())
}

/// Rebuild index map from log, truncating invalid tail implicitly.
pub fn rebuild_replay_candidate_index(
    path: &Path,
) -> Result<HashMap<u64, ReplayCandidateIndexEntry>> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut all = Vec::new();
    file.read_to_end(&mut all)?;

    let (out, valid_end) = decode_replay_candidate_index(&all);
    if valid_end < all.len() {
        file.set_len(valid_end as u64)?;
        crate::sync_storage_metadata(&file, path, false)?;
    }
    Ok(out)
}

/// Read a complete replay-candidate index without repairing or truncating it.
///
/// This is the read-only admission surface for cold maintenance planning. A
/// partial or malformed tail fails closed instead of turning observation into
/// mutation.
pub fn read_replay_candidate_index(path: &Path) -> Result<HashMap<u64, ReplayCandidateIndexEntry>> {
    let mut all = Vec::new();
    OpenOptions::new()
        .read(true)
        .open(path)?
        .read_to_end(&mut all)?;
    complete_candidate_index(&all)
}

pub(crate) fn read_candidate_index_with_limit(
    path: &Path,
    maximum: u64,
) -> Result<HashMap<u64, ReplayCandidateIndexEntry>> {
    let file = OpenOptions::new().read(true).open(path)?;
    let length = file.metadata()?.len();
    if length > maximum {
        return Err(DcqError::FailClosed(
            "replay candidate index exceeds read grant",
        ));
    }
    let mut all = Vec::new();
    file.take(length).read_to_end(&mut all)?;
    if all.len() as u64 != length {
        return Err(DcqError::FailClosed("incomplete candidate index read"));
    }
    complete_candidate_index(&all)
}
fn complete_candidate_index(all: &[u8]) -> Result<HashMap<u64, ReplayCandidateIndexEntry>> {
    let (out, valid_end) = decode_replay_candidate_index(all);
    if valid_end != all.len() {
        return Err(DcqError::FailClosed(
            "replay candidate index has a partial or malformed tail",
        ));
    }
    Ok(out)
}

fn decode_replay_candidate_index(all: &[u8]) -> (HashMap<u64, ReplayCandidateIndexEntry>, usize) {
    let mut out = HashMap::new();
    let mut cursor = 0usize;
    let mut valid_end = 0usize;
    while cursor + 4 <= all.len() {
        let len = u32::from_le_bytes(all[cursor..cursor + 4].try_into().expect("u32")) as usize;
        cursor += 4;
        if len != INDEX_ENTRY_BYTES || cursor + len + 4 > all.len() {
            break;
        }
        let payload = &all[cursor..cursor + len];
        cursor += len;
        let crc = u32::from_le_bytes(all[cursor..cursor + 4].try_into().expect("u32"));
        cursor += 4;
        if crc32c_of(payload) != crc {
            break;
        }
        let entry = ReplayCandidateIndexEntry::from_payload(payload);
        if entry.validate().is_err() {
            break;
        }
        out.insert(entry.segment_id, entry);
        valid_end = cursor;
    }
    (out, valid_end)
}

/// Validate that DCQ-enabled partitions have a usable replay-index index.
pub fn validate_replay_candidate_index_required(dcq_enabled: bool, index_ok: bool) -> Result<()> {
    if dcq_enabled && !index_ok {
        return Err(DcqError::FailClosed(
            "DCQ-enabled partition requires replay_candidate_index.v1.log",
        ));
    }
    Ok(())
}

/// Prune eligibility source selected for this partition/runtime mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneEligibilitySource {
    /// Durable replay-index index (required for DCQ-enabled partitions).
    ReplayCandidateIndex,
    /// Scan-only fallback for explicitly best-effort/non-DCQ paths.
    ScanOnlyBestEffort,
}

/// Resolve prune eligibility source by runtime mode and index availability.
pub fn resolve_prune_eligibility_source(
    dcq_enabled: bool,
    replay_index_available: bool,
) -> Result<PruneEligibilitySource> {
    if dcq_enabled {
        validate_replay_candidate_index_required(true, replay_index_available)?;
        return Ok(PruneEligibilitySource::ReplayCandidateIndex);
    }
    if replay_index_available {
        Ok(PruneEligibilitySource::ReplayCandidateIndex)
    } else {
        Ok(PruneEligibilitySource::ScanOnlyBestEffort)
    }
}

/// Recycling decision for one segment file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecycleDecision {
    /// Reuse existing file id with incremented segment generation.
    ReuseFile {
        /// Next segment generation for the reused file.
        next_segment_gen: u16,
    },
    /// Allocate a new file id because segment_gen overflowed.
    AllocateNewFile {
        /// New file id allocated after generation overflow.
        next_file_id: u64,
    },
}

/// Compute next recycling action for a sealed segment.
pub fn compute_recycle_decision(
    current_file_id: u64,
    current_segment_gen: u16,
    next_new_file_id: u64,
) -> Result<RecycleDecision> {
    if let Some(next_segment_gen) = crate::lifecycle::next_recycled_segment_gen(current_segment_gen)
    {
        return Ok(RecycleDecision::ReuseFile { next_segment_gen });
    }
    if next_new_file_id <= current_file_id {
        return Err(DcqError::FailClosed(
            "next_new_file_id must be greater than current_file_id on segment_gen overflow",
        ));
    }
    Ok(RecycleDecision::AllocateNewFile {
        next_file_id: next_new_file_id,
    })
}

/// Compute prune-eligible segment ids from index and downstream acceptance cursor.
pub fn compute_prune_eligible_segments(
    index: &HashMap<u64, ReplayCandidateIndexEntry>,
    downstream_record_seq: u64,
) -> Vec<u64> {
    let mut eligible: Vec<u64> = index
        .iter()
        .filter_map(|(segment_id, entry)| {
            if (entry.flags & INDEX_FLAG_SEALED) != 0
                && entry.replay_seq_end <= downstream_record_seq
            {
                Some(*segment_id)
            } else {
                None
            }
        })
        .collect();
    eligible.sort_unstable();
    eligible
}

/// Quarantine pruning is disabled in v1.
pub fn quarantine_pruning_enabled_v1() -> bool {
    false
}

/// Inputs for pruner batch-transition validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrunerBatchInput {
    /// Number of segment-state transitions in this batch.
    pub transition_count: u64,
    /// Whether metadata barriers are enabled/coordinated.
    pub metadata_barrier_enabled: bool,
    /// Whether this batch uses metadata barriers only.
    pub metadata_barrier_only: bool,
    /// Whether any directory ops beyond header+barrier were attempted.
    pub directory_ops_outside_header_barrier: bool,
}

/// Validate pruner batch-transition policy.
pub fn validate_pruner_batch_policy(input: PrunerBatchInput) -> Result<()> {
    if input.transition_count == 0 {
        return Err(DcqError::InvalidFormat(
            "pruner_transition_count",
            "must be greater than zero",
        ));
    }
    if input.metadata_barrier_enabled && !input.metadata_barrier_only {
        return Err(DcqError::FailClosed(
            "pruner must use metadata barrier path only when coordinator is enabled",
        ));
    }
    if input.directory_ops_outside_header_barrier {
        return Err(DcqError::FailClosed(
            "pruner must not perform directory ops outside header+barrier transitions",
        ));
    }
    Ok(())
}

/// Validate disk-budget emergency handling in prune/retention paths.
pub fn validate_prune_disk_budget_policy(
    disk_budget_hard_stop_required: bool,
    retention_relaxed: bool,
) -> Result<()> {
    if disk_budget_hard_stop_required && retention_relaxed {
        return Err(DcqError::HardStop(
            "disk-budget critical breach must hard-stop; retention relaxation is forbidden",
        ));
    }
    Ok(())
}

/// Inputs for tier-specific prune-eligibility evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierPruneEligibilityInput {
    /// Tier kind.
    pub dcq_kind: DcqKind,
    /// Segment terminal sequence under evaluation.
    pub segment_terminal_seq: u64,
    /// Durable disposition from the matching candidate chain. A raw writer's
    /// capture cursor alone cannot authorize reclamation.
    pub raw_disposition_seq_next: Option<u64>,
    /// Latest downstream downstream acceptance cursor sequence.
    pub downstream_record_seq: Option<u64>,
    /// Whether replay-index index has durable coverage for this segment.
    pub replay_index_updated: bool,
    /// Whether caller attempted to prune quarantine tier in v1.
    pub quarantine_prune_attempted: bool,
}

/// Tier-specific prune eligibility decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierPruneEligibilityDecision {
    /// Whether pruning is currently eligible.
    pub eligible: bool,
}

/// Evaluate tier-specific prune eligibility.
pub fn evaluate_tier_prune_eligibility(
    input: TierPruneEligibilityInput,
) -> Result<TierPruneEligibilityDecision> {
    match input.dcq_kind {
        DcqKind::Raw => {
            let raw_disposition_seq_next = input.raw_disposition_seq_next.ok_or(
                DcqError::FailClosed("raw pruning requires durable raw_disposition_seq_next"),
            )?;
            Ok(TierPruneEligibilityDecision {
                eligible: input.segment_terminal_seq <= raw_disposition_seq_next,
            })
        }
        DcqKind::Candidate => {
            if !input.replay_index_updated {
                return Err(DcqError::FailClosed(
                    "candidate pruning requires durable replay_candidate_index coverage",
                ));
            }
            let downstream_seq = input.downstream_record_seq.ok_or(DcqError::FailClosed(
                "candidate pruning requires downstream acceptance cursor sequence",
            ))?;
            Ok(TierPruneEligibilityDecision {
                eligible: input.segment_terminal_seq <= downstream_seq,
            })
        }
        DcqKind::Quarantine => {
            if input.quarantine_prune_attempted {
                return Err(DcqError::FailClosed("quarantine pruning is disabled in v1"));
            }
            Ok(TierPruneEligibilityDecision { eligible: false })
        }
    }
}
