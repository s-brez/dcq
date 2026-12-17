//! Segment manifest v1 append/rebuild helpers.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::coordinator::{
    standalone_metadata_barrier_grant, validate_metadata_barrier_grant_path, MetadataBarrierGrant,
};
use crate::crc32c::crc32c_of;
use crate::error::{DcqError, Result};
use crate::lifecycle::SegmentInventoryEntry;

const MANIFEST_MAGIC: u32 = u32::from_le_bytes(*b"DMF1");
const MANIFEST_VERSION: u16 = 1;
const MANIFEST_HEADER_LEN: u16 = 64;
const MANIFEST_ENTRY_PAYLOAD_BYTES: u32 = 40;
const MANIFEST_HARD_STOP_CLOSE: &str = "manifest durability file close failed";

/// Manifest entry payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Segment file id.
    pub file_id: u64,
    /// Segment generation.
    pub segment_gen: u64,
    /// Segment id.
    pub segment_id: u64,
    /// Created timestamp ns.
    pub created_ns: u64,
    /// Closed committed bytes.
    pub closed_end_bytes: u64,
}

/// Write manifest header if file is empty.
fn ensure_manifest_header(path: &Path) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;
    if file.metadata()?.len() > 0 {
        close_manifest_file(file)?;
        return Ok(());
    }
    let mut header = [0u8; MANIFEST_HEADER_LEN as usize];
    header[0..4].copy_from_slice(&MANIFEST_MAGIC.to_le_bytes());
    header[4..6].copy_from_slice(&MANIFEST_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&MANIFEST_HEADER_LEN.to_le_bytes());
    header[8..12].copy_from_slice(&MANIFEST_ENTRY_PAYLOAD_BYTES.to_le_bytes());
    file.write_all(&header)?;
    crate::sync_storage_metadata(&file, path, false)?;
    close_manifest_file(file)?;
    Ok(())
}

/// Append one manifest entry with per-entry CRC.
pub fn append_manifest_entry(path: &Path, entry: ManifestEntry) -> Result<()> {
    let metadata_dir = path
        .parent()
        .ok_or(DcqError::InvalidBinary("manifest path has no parent"))?;
    let metadata_grant = standalone_metadata_barrier_grant(metadata_dir)?;
    append_manifest_entry_with_grant(path, entry, &metadata_grant)
}

/// Append one manifest entry with per-entry CRC using an explicit metadata
/// durability grant.
pub fn append_manifest_entry_with_grant(
    path: &Path,
    entry: ManifestEntry,
    metadata_grant: &MetadataBarrierGrant,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let metadata_dir = path
        .parent()
        .ok_or(DcqError::InvalidBinary("manifest path has no parent"))?;
    validate_metadata_barrier_grant_path(metadata_grant, metadata_dir)?;
    ensure_manifest_header(path)?;

    let payload = manifest_entry_payload(entry);
    let crc = crc32c_of(&payload);

    let mut file = OpenOptions::new().append(true).open(path)?;
    file.write_all(&payload)?;
    file.write_all(&crc.to_le_bytes())?;
    crate::failpoints::maybe_fail("CP-013")?;
    crate::sync_storage_metadata(&file, path, false)?;
    close_manifest_file(file)?;
    Ok(())
}

/// Read valid manifest entries; invalid tail is dropped.
pub fn read_manifest_entries(path: &Path) -> Result<Vec<ManifestEntry>> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut all = Vec::new();
    file.read_to_end(&mut all)?;
    if all.len() < MANIFEST_HEADER_LEN as usize {
        return Err(DcqError::InvalidBinary("manifest too small for header"));
    }
    let magic = u32::from_le_bytes(all[0..4].try_into().expect("u32"));
    if magic != MANIFEST_MAGIC {
        return Err(DcqError::InvalidFixed {
            field: "manifest.magic",
            expected: MANIFEST_MAGIC as u64,
            actual: magic as u64,
        });
    }
    let version = u16::from_le_bytes(all[4..6].try_into().expect("u16"));
    if version != MANIFEST_VERSION {
        return Err(DcqError::InvalidFixed {
            field: "manifest.version",
            expected: MANIFEST_VERSION as u64,
            actual: version as u64,
        });
    }
    let header_len = u16::from_le_bytes(all[6..8].try_into().expect("u16")) as usize;
    let entry_bytes = u32::from_le_bytes(all[8..12].try_into().expect("u32")) as usize;
    if header_len != MANIFEST_HEADER_LEN as usize
        || entry_bytes != MANIFEST_ENTRY_PAYLOAD_BYTES as usize
    {
        return Err(DcqError::InvalidBinary(
            "manifest header_len/entry_bytes mismatch",
        ));
    }
    if all[12..header_len].iter().any(|byte| *byte != 0) {
        return Err(DcqError::NonZeroPadding {
            field: "manifest.header_reserved",
        });
    }

    let mut out = Vec::new();
    let mut cursor = header_len;
    let mut valid_end = header_len;
    while cursor < all.len() {
        if cursor + entry_bytes + 4 > all.len() {
            break;
        }
        let payload = &all[cursor..cursor + entry_bytes];
        cursor += entry_bytes;
        let crc = u32::from_le_bytes(all[cursor..cursor + 4].try_into().expect("u32"));
        cursor += 4;
        if crc32c_of(payload) != crc {
            break;
        }
        out.push(ManifestEntry {
            file_id: u64::from_le_bytes(payload[0..8].try_into().expect("u64")),
            segment_gen: u64::from_le_bytes(payload[8..16].try_into().expect("u64")),
            segment_id: u64::from_le_bytes(payload[16..24].try_into().expect("u64")),
            created_ns: u64::from_le_bytes(payload[24..32].try_into().expect("u64")),
            closed_end_bytes: u64::from_le_bytes(payload[32..40].try_into().expect("u64")),
        });
        valid_end = cursor;
    }
    if valid_end < all.len() {
        file.set_len(valid_end as u64)?;
        crate::sync_storage_metadata(&file, path, false)?;
    }
    close_manifest_file(file)?;
    Ok(out)
}

/// Rebuild manifest entries from scan truth.
pub fn rebuild_manifest_entries_from_scan(scan: &[SegmentInventoryEntry]) -> Vec<ManifestEntry> {
    scan.iter()
        .map(|entry| ManifestEntry {
            file_id: entry.file_id,
            segment_gen: entry.segment_gen as u64,
            segment_id: entry.segment_id,
            created_ns: entry.created_ns,
            closed_end_bytes: 0,
        })
        .collect()
}

/// Rewrite manifest file from scan truth with canonical v1 framing.
pub fn rewrite_manifest_from_scan(
    path: &Path,
    scan: &[SegmentInventoryEntry],
) -> Result<Vec<ManifestEntry>> {
    let metadata_dir = path
        .parent()
        .ok_or(DcqError::InvalidBinary("manifest path has no parent"))?;
    let metadata_grant = standalone_metadata_barrier_grant(metadata_dir)?;
    rewrite_manifest_from_scan_with_grant(path, scan, &metadata_grant)
}

/// Rewrite manifest file from scan truth using an explicit metadata durability
/// grant.
pub fn rewrite_manifest_from_scan_with_grant(
    path: &Path,
    scan: &[SegmentInventoryEntry],
    metadata_grant: &MetadataBarrierGrant,
) -> Result<Vec<ManifestEntry>> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let metadata_dir = path
        .parent()
        .ok_or(DcqError::InvalidBinary("manifest path has no parent"))?;
    validate_metadata_barrier_grant_path(metadata_grant, metadata_dir)?;
    let entries = rebuild_manifest_entries_from_scan(scan);
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;

    let mut header = [0u8; MANIFEST_HEADER_LEN as usize];
    header[0..4].copy_from_slice(&MANIFEST_MAGIC.to_le_bytes());
    header[4..6].copy_from_slice(&MANIFEST_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&MANIFEST_HEADER_LEN.to_le_bytes());
    header[8..12].copy_from_slice(&MANIFEST_ENTRY_PAYLOAD_BYTES.to_le_bytes());
    file.write_all(&header)?;

    for entry in &entries {
        let payload = manifest_entry_payload(*entry);
        let crc = crc32c_of(&payload);
        file.write_all(&payload)?;
        file.write_all(&crc.to_le_bytes())?;
    }
    crate::failpoints::maybe_fail("CP-006")?;
    crate::sync_storage_metadata(&file, path, false)?;
    close_manifest_file(file)?;
    Ok(entries)
}

/// Fail-closed guard for manifest single-writer ownership.
pub fn validate_manifest_single_writer_conflict(conflict_detected: bool) -> Result<()> {
    if conflict_detected {
        return Err(DcqError::FailClosed("concurrent manifest writer detected"));
    }
    Ok(())
}

/// Validate manifest path and segment directory reside on same filesystem.
pub fn validate_manifest_same_filesystem(manifest_path: &Path, segment_dir: &Path) -> Result<()> {
    let manifest_parent = manifest_path
        .parent()
        .ok_or(DcqError::InvalidBinary("manifest path has no parent"))?;
    std::fs::create_dir_all(manifest_parent)?;
    std::fs::create_dir_all(segment_dir)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mdev = std::fs::metadata(manifest_parent)?.dev();
        let sdev = std::fs::metadata(segment_dir)?.dev();
        if mdev != sdev {
            return Err(DcqError::FailClosed(
                "manifest and segment directory are on different filesystems",
            ));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

        let manifest_meta = std::fs::symlink_metadata(manifest_parent)?;
        let segment_meta = std::fs::symlink_metadata(segment_dir)?;
        if (manifest_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (segment_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(DcqError::FailClosed(
                "manifest/segment directory reparse-point ambiguity is not allowed",
            ));
        }

        let manifest_identity = crate::windows_fs::read_directory_identity(manifest_parent)?;
        let segment_identity = crate::windows_fs::read_directory_identity(segment_dir)?;
        if manifest_identity.volume_serial != segment_identity.volume_serial {
            return Err(DcqError::FailClosed(
                "manifest and segment directory are on different filesystems",
            ));
        }
        if manifest_identity.final_path_lower.is_empty()
            || segment_identity.final_path_lower.is_empty()
        {
            return Err(DcqError::FailClosed(
                "windows final-path resolution failed for manifest path validation",
            ));
        }
    }

    // Validate startup writability without truncating any existing manifest.
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(manifest_path)?;

    Ok(())
}

/// Validate partition metadata namespace against v1 allowlist.
pub fn validate_partition_metadata_namespace(
    partition_dir: &Path,
    scrub_ledger_enabled: bool,
    allow_cert_artifacts_dir: bool,
    allow_writer_lock: bool,
    allow_replay_candidate_index: bool,
) -> Result<()> {
    if !partition_dir.exists() {
        return Ok(());
    }
    for dir_entry in std::fs::read_dir(partition_dir)? {
        let dir_entry = dir_entry?;
        let file_name = dir_entry.file_name();
        let file_name = file_name.to_str().ok_or(DcqError::FailClosed(
            "partition metadata namespace contains non-utf8 entry",
        ))?;
        let file_type = dir_entry.file_type()?;
        if file_type.is_dir() {
            if allow_cert_artifacts_dir && file_name == "cert" {
                continue;
            }
            return Err(DcqError::FailClosed(
                "partition metadata namespace contains unsupported directory entry",
            ));
        }
        if !file_type.is_file() {
            return Err(DcqError::FailClosed(
                "partition metadata namespace contains unsupported non-file entry",
            ));
        }
        #[cfg(target_os = "linux")]
        if allow_writer_lock
            && (file_name == crate::writer_lock::activation::NAME
                || file_name == crate::writer_lock::activation::CLOSING)
        {
            crate::RawWriterActivation::inspect(partition_dir)?;
            continue;
        }
        let file_allowed = file_name.starts_with("seg.")
            || crate::segment::is_segment_staging_file_name(file_name)
            || file_name == "segments.manifest"
            || file_name == "ledger.log"
            || (scrub_ledger_enabled && file_name == "scrub_ledger.log")
            || (allow_replay_candidate_index && file_name == "replay_candidate_index.v1.log")
            || (allow_writer_lock && file_name == ".writer.lock");
        if !file_allowed {
            return Err(DcqError::FailClosed(
                "partition metadata namespace contains unsupported file entry",
            ));
        }
    }
    Ok(())
}

fn manifest_entry_payload(entry: ManifestEntry) -> [u8; MANIFEST_ENTRY_PAYLOAD_BYTES as usize] {
    let mut payload = [0u8; MANIFEST_ENTRY_PAYLOAD_BYTES as usize];
    payload[0..8].copy_from_slice(&entry.file_id.to_le_bytes());
    payload[8..16].copy_from_slice(&entry.segment_gen.to_le_bytes());
    payload[16..24].copy_from_slice(&entry.segment_id.to_le_bytes());
    payload[24..32].copy_from_slice(&entry.created_ns.to_le_bytes());
    payload[32..40].copy_from_slice(&entry.closed_end_bytes.to_le_bytes());
    payload
}

fn close_manifest_file(file: File) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::IntoRawFd;
        close_manifest_fd(file.into_raw_fd())
    }

    #[cfg(not(unix))]
    {
        drop(file);
        Ok(())
    }
}

#[cfg(unix)]
fn close_manifest_fd(fd: std::os::fd::RawFd) -> Result<()> {
    nix::unistd::close(fd).map_err(|_| DcqError::HardStop(MANIFEST_HARD_STOP_CLOSE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn close_manifest_fd_invalid_fd_hard_stop_expected() {
        let err = close_manifest_fd(-1).expect_err("invalid fd must hard-stop");
        assert!(matches!(err, DcqError::HardStop(MANIFEST_HARD_STOP_CLOSE)));
    }
}
