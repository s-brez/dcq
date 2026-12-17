//! Segment lifecycle scanning and allocation helpers.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::constants::{DATA_START, FILE_ID_MAX, SEGMENT_FOOTER_BYTES, SEGMENT_HEADER_BYTES};
use crate::error::{DcqError, Result};
use crate::layout::{SegmentFooter, SegmentHeader, SegmentHeaderInput, SegmentState};
use crate::manifest::validate_partition_metadata_namespace;
use crate::segment::{
    parse_segment_file_name, partition_key_from_partition_dir, validate_header_partition_path,
};

pub(crate) mod mutation;

const INVENTORY_SEGMENT_READ_ATTEMPTS: usize = 3;
const COLD_SEGMENT_HEADER_READ_ATTEMPTS: usize = 64;
const COLD_SEGMENT_HEADER_READ_RETRY_SLEEP: Duration = Duration::from_millis(1);

/// Parsed inventory entry for one on-disk segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentInventoryEntry {
    /// Segment file path.
    pub path: PathBuf,
    /// Segment file id.
    pub file_id: u64,
    /// Segment generation.
    pub segment_gen: u16,
    /// Segment id.
    pub segment_id: u64,
    /// Segment state from header.
    pub segment_state: SegmentState,
    /// Segment creation timestamp in ns.
    pub created_ns: u64,
    /// True only when `segment_state=SEALED` and the footer proof validated.
    pub sealed_footer_validated: bool,
}

impl SegmentInventoryEntry {
    pub(crate) fn refresh_raw_replay_state(
        &mut self,
        limit: &crate::RecoveryScanLimit,
    ) -> Result<bool> {
        use SegmentState::{Active, Prepared, Sealed, Sealing};
        crate::recovery::check_scan_limit(Some(limit))?;
        let parent = self
            .path
            .parent()
            .ok_or(DcqError::FailClosed("missing raw segment parent"))?;
        let key = partition_key_from_partition_dir(parent)?;
        let (header, footer) = read_inventory_segment(&self.path, self.file_id, &key, Some(limit))?;
        crate::recovery::check_scan_limit(Some(limit))?;
        if header.dcq_kind != crate::DcqKind::Raw
            || header.segment_id != self.segment_id
            || header.segment_gen != self.segment_gen
            || header.created_ns != self.created_ns
        {
            return Err(DcqError::FailClosed(
                "raw segment identity changed during replay",
            ));
        }
        if header.segment_state == self.segment_state {
            if !matches!(
                header.segment_state,
                SegmentState::Free | Prepared | Active | Sealing | Sealed
            ) || self.sealed_footer_validated != footer
            {
                return Err(DcqError::FailClosed("invalid raw replay inventory state"));
            }
            return Ok(false);
        }
        match (self.segment_state, header.segment_state) {
            (Prepared, Active | Sealing | Sealed)
            | (Active, Sealing | Sealed)
            | (Sealing, Sealed) => {
                self.segment_state = header.segment_state;
                self.sealed_footer_validated = footer;
                Ok(true)
            }
            _ => Err(DcqError::FailClosed("invalid raw replay state transition")),
        }
    }

    /// Return true when this entry is a published sealed segment.
    pub const fn is_validated_sealed(&self) -> bool {
        matches!(self.segment_state, SegmentState::Sealed) && self.sealed_footer_validated
    }
}

/// Inputs for publishing a segment into the durable SEALED state.
#[derive(Debug)]
pub struct PublishSealedSegmentInput<'a> {
    /// Segment path.
    pub path: &'a Path,
    /// Current segment header.
    pub current_header: &'a SegmentHeader,
    /// Crash-recoverable committed end.
    pub committed_end_bytes: u64,
    /// Total records in the segment.
    pub record_count: u64,
    /// Data records in the segment.
    pub data_record_count: u64,
    /// Maximum candidate sequence for candidate data records, or `DCQ_U64_UNDEF`.
    pub candidate_seq_max: u64,
    /// Whether unresolved commit groups remain at seal time.
    pub has_in_flight_commits: bool,
}

/// Result of publishing a sealed segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedSealedSegment {
    /// Durable sealed header.
    pub sealed_header: SegmentHeader,
    /// Validated segment footer.
    pub footer: SegmentFooter,
}

/// Scan a partition directory and return validated segment inventory.
///
/// Fails closed on malformed names, header mismatches, duplicate segment ids,
/// or SEALED segments without valid footers.
pub fn scan_partition_segments(partition_dir: &Path) -> Result<Vec<SegmentInventoryEntry>> {
    scan_partition_segments_with_deadline(partition_dir, None)
}

/// Scan a partition and check the deadline between validated inventory entries.
pub fn scan_partition_segments_until(
    partition_dir: &Path,
    deadline: std::time::Instant,
) -> Result<Vec<SegmentInventoryEntry>> {
    scan_partition_segments_with_deadline(partition_dir, Some(deadline))
}

pub(crate) fn scan_partition_segments_with_deadline(
    partition_dir: &Path,
    deadline: Option<std::time::Instant>,
) -> Result<Vec<SegmentInventoryEntry>> {
    scan_partition_segments_with_limit(
        partition_dir,
        deadline
            .map(crate::recovery::RecoveryScanLimit::Deadline)
            .as_ref(),
    )
}

pub(crate) fn scan_partition_segments_with_limit(
    partition_dir: &Path,
    limit: Option<&crate::recovery::RecoveryScanLimit>,
) -> Result<Vec<SegmentInventoryEntry>> {
    use crate::recovery::check_scan_limit;
    check_scan_limit(limit)?;
    if !partition_dir.exists() {
        return Ok(Vec::new());
    }
    validate_partition_metadata_namespace(partition_dir, true, true, true, true)?;

    let expected_partition_key = partition_key_from_partition_dir(partition_dir)?;
    let mut entries = Vec::new();
    let mut seen_segment_ids = HashSet::new();

    for dir_entry in std::fs::read_dir(partition_dir)? {
        check_scan_limit(limit)?;
        let dir_entry = dir_entry?;
        if !dir_entry.file_type()?.is_file() {
            continue;
        }
        let Some(file_name) = dir_entry.file_name().to_str().map(str::to_string) else {
            return Err(DcqError::FailClosed("non-utf8 segment file name"));
        };
        if !file_name.starts_with("seg.") {
            continue;
        }

        let file_id = parse_segment_file_name(&file_name)
            .map_err(|_| DcqError::FailClosed("malformed segment file name"))?;
        let path = dir_entry.path();
        let (header, sealed_footer_validated) =
            read_inventory_segment(&path, file_id, &expected_partition_key, limit)?;
        validate_segment_state_transition_durable(
            header.segment_state,
            true,
            true,
            sealed_footer_validated,
        )?;

        if !seen_segment_ids.insert(header.segment_id) {
            return Err(DcqError::FailClosed("duplicate segment_id detected"));
        }

        entries.push(SegmentInventoryEntry {
            path,
            file_id: header.file_id,
            segment_gen: header.segment_gen,
            segment_id: header.segment_id,
            segment_state: header.segment_state,
            created_ns: header.created_ns,
            sealed_footer_validated,
        });
    }

    check_scan_limit(limit)?;
    entries.sort_by_key(|entry| entry.segment_id);
    Ok(entries)
}

fn read_inventory_segment(
    path: &Path,
    file_id: u64,
    expected_partition_key: &crate::identity::PartitionKey,
    limit: Option<&crate::RecoveryScanLimit>,
) -> Result<(SegmentHeader, bool)> {
    let header = read_cold_header_with_limit(path, limit)?;
    if header.file_id != file_id {
        return Err(DcqError::FailClosed(
            "segment header file_id mismatch with file name",
        ));
    }
    validate_header_partition_path(&header, expected_partition_key, path)?;

    let mut sealed_footer_validated = false;
    if header.segment_state == SegmentState::Sealed {
        validate_sealed_segment_footer_bounded(path, &header, limit)?;
        sealed_footer_validated = true;
    }
    Ok((header, sealed_footer_validated))
}

fn validate_sealed_segment_footer_bounded(
    path: &Path,
    header: &SegmentHeader,
    limit: Option<&crate::RecoveryScanLimit>,
) -> Result<()> {
    let mut last_error = None;
    for attempt in 0..INVENTORY_SEGMENT_READ_ATTEMPTS {
        crate::recovery::check_scan_limit(limit)?;
        match validate_sealed_segment_footer(path, header) {
            Ok(()) => return Ok(()),
            Err(error) => {
                last_error = Some(error);
                if attempt + 1 < INVENTORY_SEGMENT_READ_ATTEMPTS {
                    std::thread::yield_now();
                }
            }
        }
    }
    Err(last_error.expect("sealed footer validation attempted at least once"))
}

/// Publish a segment into the durable SEALED state.
///
/// The footer is written and synced before `segment_state=SEALED` is published.
/// Readers may treat only `SEALED + validated footer` as scrub/prune eligible;
/// `SEALING` remains a recoverable, non-reclaimable in-progress state.
pub fn publish_sealed_segment(
    input: PublishSealedSegmentInput<'_>,
) -> Result<PublishedSealedSegment> {
    if input.has_in_flight_commits {
        return Err(DcqError::FailClosed(
            "sealed segment publication requires no in-flight commit groups",
        ));
    }
    if !matches!(
        input.current_header.segment_state,
        SegmentState::Prepared | SegmentState::Active | SegmentState::Sealing
    ) {
        return Err(DcqError::FailClosed(
            "sealed segment publication requires PREPARED, ACTIVE, or SEALING header state",
        ));
    }
    if input.committed_end_bytes < DATA_START as u64
        || input.committed_end_bytes
            > input
                .current_header
                .capacity_bytes
                .saturating_sub(SEGMENT_FOOTER_BYTES as u64)
    {
        return Err(DcqError::FailClosed(
            "sealed segment publication committed_end_bytes out of bounds",
        ));
    }

    let sealing_header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: input.current_header.dcq_kind,
        file_id: input.current_header.file_id,
        segment_gen: input.current_header.segment_gen,
        segment_state: SegmentState::Sealing,
        created_ns: input.current_header.created_ns,
        capacity_bytes: input.current_header.capacity_bytes,
        committed_end_bytes: input.committed_end_bytes,
        identity: input.current_header.identity.clone(),
    })?;
    let sealed_header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: input.current_header.dcq_kind,
        file_id: input.current_header.file_id,
        segment_gen: input.current_header.segment_gen,
        segment_state: SegmentState::Sealed,
        created_ns: input.current_header.created_ns,
        capacity_bytes: input.current_header.capacity_bytes,
        committed_end_bytes: input.committed_end_bytes,
        identity: input.current_header.identity.clone(),
    })?;
    let footer = SegmentFooter {
        segment_id: sealed_header.segment_id,
        record_count: input.record_count,
        data_record_count: input.data_record_count,
        bytes_committed: input.committed_end_bytes,
        candidate_seq_max: input.candidate_seq_max,
    };
    let footer_bytes = footer.to_bytes()?;
    let sealing_header_bytes = sealing_header.to_bytes();
    let sealed_header_bytes = sealed_header.to_bytes();

    let mut file = OpenOptions::new().read(true).write(true).open(input.path)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&sealing_header_bytes)?;
    crate::failpoints::maybe_fail("CP-014")?;
    file.seek(SeekFrom::Start(input.committed_end_bytes))?;
    file.write_all(&footer_bytes)?;
    crate::failpoints::maybe_fail("CP-015")?;
    crate::sync_storage_metadata(&file, input.path, false)?;
    crate::failpoints::maybe_fail("CP-016")?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&sealed_header_bytes)?;
    crate::failpoints::maybe_fail("CP-017")?;
    crate::sync_storage_metadata(&file, input.path, false)?;
    crate::failpoints::maybe_fail("CP-018")?;
    validate_sealed_segment_footer(input.path, &sealed_header)?;

    Ok(PublishedSealedSegment {
        sealed_header,
        footer,
    })
}

/// Compute the next monotonic file id from scan-truth inventory.
pub fn next_new_file_id(entries: &[SegmentInventoryEntry]) -> Result<u64> {
    let Some(max_file_id) = entries.iter().map(|entry| entry.file_id).max() else {
        return Ok(0);
    };
    if max_file_id >= FILE_ID_MAX {
        return Err(DcqError::FailClosed("file_id space exhausted"));
    }
    Ok(max_file_id + 1)
}

/// Compute the next generation for recycled file reuse.
///
/// Returns `None` when generation would overflow and callers must allocate a
/// new file id.
pub fn next_recycled_segment_gen(current_segment_gen: u16) -> Option<u16> {
    current_segment_gen.checked_add(1)
}

/// Validate recycled segment header transition.
pub fn validate_recycled_header_transition(
    previous: &SegmentHeader,
    updated: &SegmentHeader,
) -> Result<()> {
    if !matches!(
        previous.segment_state,
        SegmentState::Free
            | SegmentState::Prepared
            | SegmentState::Pruned
            | SegmentState::InvalidatedGap
            | SegmentState::CorruptChecksum
    ) {
        return Err(DcqError::FailClosed(
            "recycled header transition requires recyclable previous segment_state",
        ));
    }
    if updated.segment_state != SegmentState::Prepared {
        return Err(DcqError::FailClosed(
            "recycled header transition must set segment_state=PREPARED",
        ));
    }
    if updated.committed_end_bytes != DATA_START as u64 {
        return Err(DcqError::FailClosed(
            "recycled header transition must reset committed_end_bytes to DATA_START",
        ));
    }
    if previous.file_id != updated.file_id {
        return Err(DcqError::FailClosed(
            "recycled header transition changed file_id",
        ));
    }
    let Some(expected_gen) = next_recycled_segment_gen(previous.segment_gen) else {
        return Err(DcqError::FailClosed(
            "segment_gen overflow requires allocating a new file_id",
        ));
    };
    if updated.segment_gen != expected_gen {
        return Err(DcqError::FailClosed(
            "recycled header transition must increment segment_gen",
        ));
    }
    updated.validate_segment_identity()?;
    Ok(())
}

/// Validate durable segment-state transition evidence.
pub fn validate_segment_state_transition_durable(
    next_state: SegmentState,
    header_written: bool,
    barrier_applied: bool,
    segment_footer_written_for_sealed: bool,
) -> Result<()> {
    if !header_written || !barrier_applied {
        return Err(DcqError::FailClosed(
            "segment state transition must persist header update plus durability barrier",
        ));
    }
    if next_state == SegmentState::Sealed && !segment_footer_written_for_sealed {
        return Err(DcqError::FailClosed(
            "sealed segment transition requires authoritative SegmentFooter",
        ));
    }
    Ok(())
}

/// Read and parse one segment header from a segment file.
pub fn read_segment_header(path: &Path) -> Result<SegmentHeader> {
    let mut file = File::open(path)?;
    let mut header_bytes = [0u8; SEGMENT_HEADER_BYTES];
    file.read_exact(&mut header_bytes)?;
    SegmentHeader::from_bytes(&header_bytes)
}

/// Read and parse one segment header from a cold lifecycle path with bounded
/// retry for concurrent header-transition visibility.
///
/// This is only for inventory, preparation, pruning, and other cold metadata
/// scans. Side-effecting committed readers use [`read_segment_header`] and fail
/// immediately so committed corruption remains fail-closed.
pub fn read_segment_header_cold_retry(path: &Path) -> Result<SegmentHeader> {
    read_cold_header_with_limit(path, None)
}

pub(crate) fn read_cold_header_with_limit(
    path: &Path,
    limit: Option<&crate::RecoveryScanLimit>,
) -> Result<SegmentHeader> {
    retry_cold_header(limit, || read_segment_header(path))
}

/// Observe a file already bound by its descriptor. A lifecycle transition can
/// briefly expose the new state and the previous checksum in a single read.
#[cfg(unix)]
pub fn read_segment_header_at_cold_retry(
    file: &File,
    deadline: Option<std::time::Instant>,
) -> Result<SegmentHeader> {
    use std::os::unix::fs::FileExt;
    let limit = deadline.map(crate::RecoveryScanLimit::Deadline);
    retry_cold_header(limit.as_ref(), || {
        let mut bytes = [0; SEGMENT_HEADER_BYTES];
        file.read_exact_at(&mut bytes, 0)?;
        SegmentHeader::from_bytes(&bytes)
    })
}

pub(crate) fn retry_cold_header(
    limit: Option<&crate::RecoveryScanLimit>,
    mut read: impl FnMut() -> Result<SegmentHeader>,
) -> Result<SegmentHeader> {
    let mut last_error = None;
    for attempt in 0..COLD_SEGMENT_HEADER_READ_ATTEMPTS {
        crate::recovery::check_scan_limit(limit)?;
        match read() {
            Ok(header) => return Ok(header),
            Err(error)
                if segment_header_read_may_be_transient(&error)
                    && attempt + 1 < COLD_SEGMENT_HEADER_READ_ATTEMPTS =>
            {
                last_error = Some(error);
                std::thread::sleep(COLD_SEGMENT_HEADER_READ_RETRY_SLEEP);
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error.expect("cold segment header retry stores the last transient error"))
}

fn segment_header_read_may_be_transient(error: &DcqError) -> bool {
    match error {
        DcqError::Io(io_error) => io_error.kind() == std::io::ErrorKind::UnexpectedEof,
        DcqError::InvalidFixed { .. }
        | DcqError::CrcMismatch { .. }
        | DcqError::NonZeroPadding { .. }
        | DcqError::InvalidBinary(_) => true,
        _ => false,
    }
}

/// Validate SEALED footer presence and integrity.
pub fn validate_sealed_segment_footer(path: &Path, header: &SegmentHeader) -> Result<()> {
    if header.segment_state != SegmentState::Sealed {
        return Ok(());
    }
    read_retained_segment_footer(path, header)?;
    Ok(())
}

/// Read and validate the footer retained at a sealed or reclaimed segment's boundary.
pub fn read_retained_segment_footer(path: &Path, header: &SegmentHeader) -> Result<SegmentFooter> {
    if header.capacity_bytes < SEGMENT_FOOTER_BYTES as u64
        || header.committed_end_bytes < DATA_START as u64
        || header.committed_end_bytes
            > header
                .capacity_bytes
                .saturating_sub(SEGMENT_FOOTER_BYTES as u64)
    {
        return Err(DcqError::FailClosed("segment too small for footer"));
    }
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(header.committed_end_bytes))?;
    let mut footer_bytes = [0u8; SEGMENT_FOOTER_BYTES];
    file.read_exact(&mut footer_bytes)?;
    let footer = SegmentFooter::from_bytes(&footer_bytes)?;
    if footer.segment_id != header.segment_id {
        return Err(DcqError::FailClosed("sealed footer segment_id mismatch"));
    }
    if footer.bytes_committed != header.committed_end_bytes {
        return Err(DcqError::FailClosed(
            "sealed footer bytes_committed mismatch",
        ));
    }
    Ok(footer)
}
