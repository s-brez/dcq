//! Segment preparation helpers.

use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::barrier::{
    mark_segment_header_writeback_dirty, record_invariant_violation_and_hard_stop,
    IncidentLedgerAppendInput, IncidentLedgerReason, IncidentRecoveryState,
};
use crate::constants::{COMMIT_MARKER_SLOT_BYTES, DATA_START, SEGMENT_HEADER_BYTES};
use crate::coordinator::{
    standalone_metadata_barrier_grant, validate_metadata_barrier_grant_path, MetadataBarrierGrant,
};
use crate::error::{DcqError, Result};
use crate::identity::{DcqIdentity, DcqKind};
use crate::layout::{CommitMarker, SegmentHeader, SegmentHeaderInput, SegmentState};
use crate::segment::{
    format_segment_file_name, format_segment_staging_file_name, parse_segment_file_name,
};

const PREPARE_LEDGER_SEGMENT_FSYNC: &str = "INV:SEGMENT_PREP_FILE_FSYNC";
const PREPARE_LEDGER_SEGMENT_CLOSE: &str = "INV:SEGMENT_PREP_FILE_CLOSE";
const PREPARE_LEDGER_DIR_FSYNC: &str = "INV:SEGMENT_PREP_DIR_FSYNC";
const PREPARE_HARD_STOP_SEGMENT_FSYNC: &str = "segment preparer file fsync failed";
const PREPARE_HARD_STOP_SEGMENT_CLOSE: &str = "segment preparer file close failed";
const PREPARE_HARD_STOP_DIR_FSYNC: &str = "segment preparer directory fsync failed";
const PREPARE_HARD_STOP_DIR_CLOSE: &str = "segment preparer directory close failed";

/// Result of preparing a segment file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSegment {
    /// Segment file path.
    pub path: PathBuf,
    /// Prepared header persisted to disk.
    pub header: SegmentHeader,
}

/// Parameters for segment preparation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareSegmentRequest {
    /// Tier kind.
    pub dcq_kind: DcqKind,
    /// Segment file id.
    pub file_id: u64,
    /// Segment generation.
    pub segment_gen: u16,
    /// Creation timestamp in ns.
    pub created_ns: u64,
    /// Segment file capacity.
    pub capacity_bytes: u64,
    /// Segment identity.
    pub identity: DcqIdentity,
}

/// Result of one recycle preparation attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecyclePreparedSegment {
    /// Existing segment file was reused with incremented generation.
    Reused(PreparedSegment),
    /// Existing file reached generation overflow and a new file id was allocated.
    AllocatedNew(PreparedSegment),
}

/// Deterministic K-batch policy for prepared-segment creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrepareSegmentBatchPolicy {
    /// Fixed batch size `K` for this run.
    pub fixed_batch_size_k: usize,
    /// Configured prepared-segment pool maximum.
    pub prepared_segments_max: usize,
}

/// Metadata barrier used to durably persist directory namespace updates.
pub trait MetadataBarrier: Send + Sync {
    /// Schedule and execute directory durability for the partition path.
    fn flush_parent_dir(&self, partition_dir: &Path, grant: &MetadataBarrierGrant) -> Result<()>;
}

/// Synchronous metadata barrier implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct SyncDirBarrier;

impl MetadataBarrier for SyncDirBarrier {
    fn flush_parent_dir(&self, partition_dir: &Path, grant: &MetadataBarrierGrant) -> Result<()> {
        validate_metadata_barrier_grant_path(grant, partition_dir)?;
        sync_parent_dir(partition_dir)
    }
}

/// Validate mandatory directory-flush policy.
pub fn validate_directory_flush_policy(
    namespace_mutation_performed: bool,
    flush_parent_dir_called: bool,
    flush_has_metadata_grant: bool,
) -> Result<()> {
    if namespace_mutation_performed && !flush_parent_dir_called {
        return Err(DcqError::HardStop(
            "directory durability flush is required after namespace mutation",
        ));
    }
    if flush_parent_dir_called && !flush_has_metadata_grant {
        return Err(DcqError::FailClosed(
            "directory durability flush requires explicit metadata coordinator grant",
        ));
    }
    Ok(())
}

/// Prepare a new segment file and initialize header + commit marker region.
pub fn prepare_new_segment(
    partition_dir: &Path,
    dcq_kind: DcqKind,
    file_id: u64,
    segment_gen: u16,
    created_ns: u64,
    capacity_bytes: u64,
    identity: DcqIdentity,
) -> Result<PreparedSegment> {
    let barrier = SyncDirBarrier;
    let metadata_grant = standalone_metadata_barrier_grant(partition_dir)?;
    let request = PrepareSegmentRequest {
        dcq_kind,
        file_id,
        segment_gen,
        created_ns,
        capacity_bytes,
        identity,
    };
    prepare_new_segment_with_barrier(partition_dir, request, &barrier, &metadata_grant)
}

/// Prepare a new segment file and publish it only after metadata barrier completion.
pub fn prepare_new_segment_with_barrier(
    partition_dir: &Path,
    request: PrepareSegmentRequest,
    barrier: &dyn MetadataBarrier,
    metadata_grant: &MetadataBarrierGrant,
) -> Result<PreparedSegment> {
    if validate_metadata_barrier_grant_path(metadata_grant, partition_dir).is_err() {
        return Err(DcqError::FailClosed(
            "directory durability flush must use a matching metadata coordinator grant",
        ));
    }
    validate_directory_flush_policy(true, true, true)?;
    let prepared = prepare_segment_file(partition_dir, request)?;
    if barrier
        .flush_parent_dir(partition_dir, metadata_grant)
        .is_err()
    {
        return hard_stop_with_prepare_ledger(
            partition_dir,
            &prepared.header.identity,
            None,
            IncidentLedgerReason::FsyncFail,
            PREPARE_LEDGER_DIR_FSYNC,
            PREPARE_HARD_STOP_DIR_FSYNC,
        );
    }

    Ok(prepared)
}

/// Prepare exactly one deterministic K-batch of new segment files and perform
/// one directory durability flush after all batch members are initialized.
pub fn prepare_new_segment_batch_with_barrier(
    partition_dir: &Path,
    requests: &[PrepareSegmentRequest],
    policy: PrepareSegmentBatchPolicy,
    barrier: &dyn MetadataBarrier,
    metadata_grant: &MetadataBarrierGrant,
) -> Result<Vec<PreparedSegment>> {
    validate_prepare_segment_batch_policy(requests, policy)?;
    validate_metadata_barrier_grant_path(metadata_grant, partition_dir)?;
    validate_directory_flush_policy(true, true, true)?;

    let mut prepared = Vec::with_capacity(requests.len());
    for request in requests {
        prepared.push(prepare_segment_file(partition_dir, request.clone())?);
    }

    if barrier
        .flush_parent_dir(partition_dir, metadata_grant)
        .is_err()
    {
        let first_prepared = prepared
            .first()
            .ok_or(DcqError::HardStop(PREPARE_HARD_STOP_DIR_FSYNC))?;
        return hard_stop_with_prepare_ledger(
            partition_dir,
            &first_prepared.header.identity,
            Some(first_prepared.header.segment_id),
            IncidentLedgerReason::FsyncFail,
            PREPARE_LEDGER_DIR_FSYNC,
            PREPARE_HARD_STOP_DIR_FSYNC,
        );
    }
    Ok(prepared)
}

/// Prepare the next segment from an existing recyclable file.
///
/// Reuse path rewrites the existing file in place with incremented
/// `segment_gen`, resets CommitMarker slots, and persists via one durability
/// barrier (`sync_all`). If generation would overflow, a new file id is
/// allocated via `prepare_new_segment`.
pub fn prepare_recycled_segment(
    partition_dir: &Path,
    existing_segment_path: &Path,
    previous_header: &SegmentHeader,
    created_ns: u64,
    next_new_file_id: u64,
) -> Result<RecyclePreparedSegment> {
    prepare_recycled_segment_with_preallocator(
        partition_dir,
        existing_segment_path,
        previous_header,
        created_ns,
        next_new_file_id,
        |file, bytes| {
            #[cfg(target_os = "linux")]
            if previous_header.segment_state == SegmentState::Pruned {
                return crate::barrier::allocate_with_retention_floor(
                    file,
                    bytes,
                    Some(previous_header),
                    matches!(previous_header.dcq_kind, DcqKind::Raw | DcqKind::Candidate),
                    || preallocate_file_on_disk(file, bytes),
                );
            }
            preallocate_segment(file, bytes, previous_header.dcq_kind)
        },
    )
}

fn prepare_recycled_segment_with_preallocator(
    partition_dir: &Path,
    existing_segment_path: &Path,
    previous_header: &SegmentHeader,
    created_ns: u64,
    next_new_file_id: u64,
    preallocate: impl FnOnce(&File, u64) -> Result<()>,
) -> Result<RecyclePreparedSegment> {
    let Some(file_name) = existing_segment_path
        .file_name()
        .and_then(|value| value.to_str())
    else {
        return Err(DcqError::FailClosed(
            "recycled segment path must have a UTF-8 file name",
        ));
    };
    let file_id_from_path = parse_segment_file_name(file_name)
        .map_err(|_| DcqError::FailClosed("recycled segment file name is malformed"))?;
    if file_id_from_path != previous_header.file_id {
        return Err(DcqError::FailClosed(
            "recycled segment path file_id mismatch with previous header",
        ));
    }

    let mut file = crate::lifecycle::mutation::lock_segment_file(existing_segment_path)?;
    #[cfg(target_os = "linux")]
    crate::barrier::verify_recycle_unselected(existing_segment_path, &file)?;
    if crate::lifecycle::mutation::read_locked_segment_header(&mut file)? != *previous_header {
        return Err(DcqError::FailClosed(
            "recycle input differs from the current segment header",
        ));
    }
    if matches!(
        previous_header.segment_state,
        SegmentState::Prepared | SegmentState::Free
    ) && !crate::marker::initial_marker_slots(&mut file)?
    {
        return Err(DcqError::FailClosed(
            "recycle requires the original unused marker slots",
        ));
    }

    if let Some(next_segment_gen) =
        crate::lifecycle::next_recycled_segment_gen(previous_header.segment_gen)
    {
        let updated = SegmentHeader::new(SegmentHeaderInput {
            dcq_kind: previous_header.dcq_kind,
            file_id: previous_header.file_id,
            segment_gen: next_segment_gen,
            segment_state: SegmentState::Prepared,
            created_ns,
            capacity_bytes: previous_header.capacity_bytes,
            committed_end_bytes: DATA_START as u64,
            identity: previous_header.identity.clone(),
        })?;
        crate::lifecycle::validate_recycled_header_transition(previous_header, &updated)?;

        // A durably pruned segment may have had its data blocks physically
        // deallocated. Restore full allocation before publishing PREPARED so
        // reuse never moves filesystem allocation into the append/roll path.
        preallocate(&file, previous_header.capacity_bytes)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&updated.to_bytes())?;
        file.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64))?;
        file.write_all(&CommitMarker::empty().to_bytes()?)?;
        file.seek(SeekFrom::Start(
            (SEGMENT_HEADER_BYTES + COMMIT_MARKER_SLOT_BYTES) as u64,
        ))?;
        file.write_all(&[0u8; COMMIT_MARKER_SLOT_BYTES])?;
        sync_segment_file_with_ledger(
            &file,
            partition_dir,
            &updated.identity,
            Some(updated.segment_id),
        )?;
        mark_segment_header_writeback_dirty(existing_segment_path)?;
        close_file_with_prepare_ledger(
            file,
            partition_dir,
            &updated.identity,
            Some(updated.segment_id),
            PREPARE_LEDGER_SEGMENT_CLOSE,
            PREPARE_HARD_STOP_SEGMENT_CLOSE,
        )?;

        return Ok(RecyclePreparedSegment::Reused(PreparedSegment {
            path: existing_segment_path.to_path_buf(),
            header: updated,
        }));
    }

    if next_new_file_id <= previous_header.file_id {
        return Err(DcqError::FailClosed(
            "next_new_file_id must advance when segment_gen overflows",
        ));
    }
    let prepared = prepare_new_segment(
        partition_dir,
        previous_header.dcq_kind,
        next_new_file_id,
        0,
        created_ns,
        previous_header.capacity_bytes,
        previous_header.identity.clone(),
    )?;
    Ok(RecyclePreparedSegment::AllocatedNew(prepared))
}

fn preallocate_segment(file: &File, capacity_bytes: u64, kind: DcqKind) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::barrier::allocate_with_retention_floor(
            file,
            capacity_bytes,
            None,
            matches!(kind, DcqKind::Raw | DcqKind::Candidate),
            || preallocate_file_on_disk(file, capacity_bytes),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = kind;
        preallocate_file_on_disk(file, capacity_bytes)
    }
}

fn preallocate_file_on_disk(file: &File, capacity_bytes: u64) -> Result<()> {
    if capacity_bytes == 0 {
        return Err(DcqError::InvalidFormat(
            "capacity_bytes",
            "must be greater than zero",
        ));
    }

    #[cfg(windows)]
    {
        crate::windows_fs::preallocate_file(file, capacity_bytes)
    }

    #[cfg(not(windows))]
    {
        file.set_len(capacity_bytes).map_err(|error| {
            crate::error::storage_allocation_error(error, "segment file length allocation failed")
        })?;

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;

            let file_len = i64::try_from(capacity_bytes).map_err(|_| {
                DcqError::InvalidFormat("capacity_bytes", "must fit i64 for fallocate")
            })?;
            match nix::fcntl::fallocate(
                file.as_raw_fd(),
                nix::fcntl::FallocateFlags::empty(),
                0,
                file_len,
            ) {
                Ok(()) => {}
                Err(
                    nix::errno::Errno::ENOSYS
                    | nix::errno::Errno::EOPNOTSUPP
                    | nix::errno::Errno::EINVAL,
                ) => {}
                Err(error) => {
                    return Err(crate::error::storage_allocation_error(
                        std::io::Error::from_raw_os_error(error as i32),
                        "segment physical allocation failed",
                    ));
                }
            }
        }

        Ok(())
    }
}

fn sync_parent_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let dir = File::open(path)?;
        if crate::sync_storage_metadata(&dir, path, true).is_err() {
            return Err(DcqError::HardStop(PREPARE_HARD_STOP_DIR_FSYNC));
        }
        close_file_without_prepare_ledger(dir, PREPARE_HARD_STOP_DIR_CLOSE)?;
        Ok(())
    }

    #[cfg(windows)]
    {
        crate::windows_fs::sync_directory(path)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

fn validate_prepare_segment_batch_policy(
    requests: &[PrepareSegmentRequest],
    policy: PrepareSegmentBatchPolicy,
) -> Result<()> {
    if policy.fixed_batch_size_k == 0 {
        return Err(DcqError::InvalidFormat("fixed_batch_size_k", "must be > 0"));
    }
    if policy.prepared_segments_max == 0 {
        return Err(DcqError::InvalidFormat(
            "prepared_segments_max",
            "must be > 0",
        ));
    }
    if policy.fixed_batch_size_k > policy.prepared_segments_max {
        return Err(DcqError::FailClosed(
            "fixed_batch_size_k must be <= prepared_segments_max",
        ));
    }
    if requests.len() != policy.fixed_batch_size_k {
        return Err(DcqError::InvalidFormat(
            "prepare_batch_requests",
            "must contain exactly fixed_batch_size_k requests",
        ));
    }
    Ok(())
}

fn prepare_segment_file(
    partition_dir: &Path,
    request: PrepareSegmentRequest,
) -> Result<PreparedSegment> {
    let kind = request.dcq_kind;
    prepare_segment_file_with_preallocator(partition_dir, request, |file, bytes| {
        preallocate_segment(file, bytes, kind)
    })
}

fn prepare_segment_file_with_preallocator(
    partition_dir: &Path,
    request: PrepareSegmentRequest,
    preallocate: impl FnOnce(&File, u64) -> Result<()>,
) -> Result<PreparedSegment> {
    fs::create_dir_all(partition_dir)?;

    let PrepareSegmentRequest {
        dcq_kind,
        file_id,
        segment_gen,
        created_ns,
        capacity_bytes,
        identity,
    } = request;

    let file_name = format_segment_file_name(file_id)?;
    let path = partition_dir.join(file_name);
    require_unpublished_path(&path)?;
    let staging_path = partition_dir.join(format_segment_staging_file_name(file_id)?);
    remove_stale_staging_file(partition_dir, &staging_path)?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&staging_path)?;
    crate::failpoints::maybe_fail("CP-005")?;

    if let Err(allocation_error) = preallocate(&file, capacity_bytes) {
        drop(file);
        fs::remove_file(&staging_path)?;
        sync_parent_dir(partition_dir)?;
        return Err(allocation_error);
    }

    let header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind,
        file_id,
        segment_gen,
        segment_state: SegmentState::Prepared,
        created_ns,
        capacity_bytes,
        committed_end_bytes: DATA_START as u64,
        identity,
    })?;
    let header_bytes = header.to_bytes();
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header_bytes)?;
    crate::failpoints::maybe_fail("CP-007")?;

    let marker0 = CommitMarker::empty().to_bytes()?;
    file.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64))?;
    file.write_all(&marker0)?;

    let marker1 = [0u8; COMMIT_MARKER_SLOT_BYTES];
    file.seek(SeekFrom::Start(
        (SEGMENT_HEADER_BYTES + COMMIT_MARKER_SLOT_BYTES) as u64,
    ))?;
    file.write_all(&marker1)?;

    sync_segment_file_with_ledger(
        &file,
        partition_dir,
        &header.identity,
        Some(header.segment_id),
    )?;
    crate::failpoints::maybe_fail("CP-006")?;
    close_file_with_prepare_ledger(
        file,
        partition_dir,
        &header.identity,
        Some(header.segment_id),
        PREPARE_LEDGER_SEGMENT_CLOSE,
        PREPARE_HARD_STOP_SEGMENT_CLOSE,
    )?;
    publish_staged_segment(&staging_path, &path)?;
    mark_segment_header_writeback_dirty(&path)?;

    Ok(PreparedSegment { path, header })
}

#[cfg(test)]
mod tests;

fn require_unpublished_path(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "segment final path already exists",
        )
        .into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn remove_stale_staging_file(partition_dir: &Path, staging_path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(staging_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(DcqError::FailClosed(
            "segment staging path is not a regular file",
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let parent_metadata = fs::symlink_metadata(partition_dir)?;
        if metadata.nlink() != 1 || metadata.dev() != parent_metadata.dev() {
            return Err(DcqError::FailClosed(
                "segment staging path has unsafe filesystem identity",
            ));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(DcqError::FailClosed(
                "segment staging path is a reparse point",
            ));
        }
    }

    fs::remove_file(staging_path)?;
    Ok(())
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn publish_staged_segment(staging_path: &Path, final_path: &Path) -> Result<()> {
    nix::fcntl::renameat2(
        None,
        staging_path,
        None,
        final_path,
        nix::fcntl::RenameFlags::RENAME_NOREPLACE,
    )
    .map_err(|error| std::io::Error::from_raw_os_error(error as i32))?;
    Ok(())
}

#[cfg(windows)]
fn publish_staged_segment(staging_path: &Path, final_path: &Path) -> Result<()> {
    fs::rename(staging_path, final_path)?;
    Ok(())
}

#[cfg(not(any(all(target_os = "linux", target_env = "gnu"), windows)))]
fn publish_staged_segment(_staging_path: &Path, _final_path: &Path) -> Result<()> {
    Err(DcqError::UnsupportedMode {
        mode: "segment_prepare",
        detail: "atomic no-replace publication is unsupported on this platform",
    })
}

fn sync_segment_file_with_ledger(
    file: &File,
    partition_dir: &Path,
    identity: &DcqIdentity,
    segment_id: Option<u64>,
) -> Result<()> {
    if crate::sync_storage_metadata(file, partition_dir, true).is_err() {
        return hard_stop_with_prepare_ledger(
            partition_dir,
            identity,
            segment_id,
            IncidentLedgerReason::FsyncFail,
            PREPARE_LEDGER_SEGMENT_FSYNC,
            PREPARE_HARD_STOP_SEGMENT_FSYNC,
        );
    }
    Ok(())
}

fn close_file_with_prepare_ledger(
    file: File,
    partition_dir: &Path,
    identity: &DcqIdentity,
    segment_id: Option<u64>,
    detail: &str,
    reason: &'static str,
) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::IntoRawFd;

        let fd = file.into_raw_fd();
        if nix::unistd::close(fd).is_err() {
            return hard_stop_with_prepare_ledger(
                partition_dir,
                identity,
                segment_id,
                IncidentLedgerReason::FsyncFail,
                detail,
                reason,
            );
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = (identity, segment_id, detail, reason);
        let _ = partition_dir;
        drop(file);
        Ok(())
    }
}

fn close_file_without_prepare_ledger(file: File, reason: &'static str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::IntoRawFd;

        let fd = file.into_raw_fd();
        if nix::unistd::close(fd).is_err() {
            return Err(DcqError::HardStop(reason));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = reason;
        drop(file);
        Ok(())
    }
}

fn hard_stop_with_prepare_ledger<T>(
    partition_dir: &Path,
    identity: &DcqIdentity,
    segment_id: Option<u64>,
    incident_reason: IncidentLedgerReason,
    detail: &str,
    reason: &'static str,
) -> Result<T> {
    let ledger_path = partition_dir.join("ledger.log");
    let input = IncidentLedgerAppendInput {
        node_id: identity.node_id.as_str(),
        subject: identity.subject.as_str(),
        payload_lineage_id: identity.payload_lineage_id.as_str(),
        normalization_profile_id: identity.normalization_profile_id.as_str(),
        segment_id,
        reason: incident_reason,
        detail,
        expected_seq: None,
        observed_seq: None,
        recovery_state: IncidentRecoveryState::OperatorRequired,
        invalid_segment: false,
        related_ledger_id: None,
    };
    match record_invariant_violation_and_hard_stop(&ledger_path, input, reason) {
        Err(DcqError::HardStop(msg)) => Err(DcqError::HardStop(msg)),
        Err(_) => Err(DcqError::HardStop(reason)),
        Ok(()) => Err(DcqError::HardStop(reason)),
    }
}
