//! Segment naming and id/path validation helpers.

use std::path::Path;

use crate::constants::FILE_ID_MAX;
use crate::error::{DcqError, Result};
use crate::identity::{DcqIdentity, DcqKind, PartitionKey};
use crate::layout::SegmentHeader;

const SEGMENT_STAGING_FILE_PREFIX: &str = ".seg.prepare.";

/// Compute `segment_id = (file_id << 16) | segment_gen`.
pub fn segment_id(file_id: u64, segment_gen: u16) -> Result<u64> {
    if file_id > FILE_ID_MAX {
        return Err(DcqError::SegmentIdInvariant("file_id exceeds 48 bits"));
    }
    Ok((file_id << 16) | u64::from(segment_gen))
}

/// Extract `file_id` from segment id.
pub const fn extract_file_id(segment_id: u64) -> u64 {
    segment_id >> 16
}

/// Extract `segment_gen` from segment id.
pub const fn extract_segment_gen(segment_id: u64) -> u16 {
    (segment_id & 0xffff) as u16
}

/// Format immutable segment filename (`seg.<file_id_hex>`).
pub fn format_segment_file_name(file_id: u64) -> Result<String> {
    if file_id > FILE_ID_MAX {
        return Err(DcqError::SegmentIdInvariant("file_id exceeds 48 bits"));
    }
    Ok(format!("seg.{file_id:012x}"))
}

/// Format the staging filename for a reserved segment before publication.
pub fn format_segment_staging_file_name(file_id: u64) -> Result<String> {
    if file_id > FILE_ID_MAX {
        return Err(DcqError::SegmentIdInvariant("file_id exceeds 48 bits"));
    }
    Ok(format!("{SEGMENT_STAGING_FILE_PREFIX}{file_id:012x}"))
}

pub(crate) fn is_segment_staging_file_name(file_name: &str) -> bool {
    file_name
        .strip_prefix(SEGMENT_STAGING_FILE_PREFIX)
        .is_some_and(|hex| {
            hex.len() == 12
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

/// Parse immutable segment filename and return file id.
pub fn parse_segment_file_name(file_name: &str) -> Result<u64> {
    let hex = file_name
        .strip_prefix("seg.")
        .ok_or(DcqError::InvalidFormat(
            "segment_file_name",
            "must start with seg.",
        ))?;
    if hex.len() != 12 {
        return Err(DcqError::InvalidFormat(
            "segment_file_name",
            "file_id hex must be 12 chars",
        ));
    }
    if !hex
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(DcqError::InvalidFormat(
            "segment_file_name",
            "file_id hex must be lowercase hex",
        ));
    }
    let file_id = u64::from_str_radix(hex, 16)
        .map_err(|_| DcqError::InvalidFormat("segment_file_name", "invalid file_id"))?;
    if file_id > FILE_ID_MAX {
        return Err(DcqError::SegmentIdInvariant("file_id exceeds 48 bits"));
    }
    Ok(file_id)
}

/// Parse `<node_id>/<dcq_kind>/<subject>/<payload_lineage_id>/<normalization_profile_id>` from a
/// partition directory path.
pub fn partition_key_from_partition_dir(partition_dir: &Path) -> Result<PartitionKey> {
    let normalization_profile_id =
        partition_dir
            .file_name()
            .and_then(|x| x.to_str())
            .ok_or(DcqError::InvalidBinary(
                "partition path missing normalization_profile_id component",
            ))?;
    let payload_lineage_id = partition_dir
        .parent()
        .and_then(Path::file_name)
        .and_then(|x| x.to_str())
        .ok_or(DcqError::InvalidBinary(
            "partition path missing payload_lineage_id component",
        ))?;
    let subject = partition_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|x| x.to_str())
        .ok_or(DcqError::InvalidBinary(
            "partition path missing subject component",
        ))?;
    let dcq_kind = partition_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|x| x.to_str())
        .ok_or(DcqError::InvalidBinary(
            "partition path missing dcq_kind component",
        ))?;
    let node_id = partition_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|x| x.to_str())
        .ok_or(DcqError::InvalidBinary(
            "partition path missing node_id component",
        ))?;

    let identity = DcqIdentity::new(
        node_id,
        subject,
        payload_lineage_id,
        normalization_profile_id,
    )?;
    let dcq_kind = dcq_kind.parse::<DcqKind>()?;
    Ok(PartitionKey::new(identity, dcq_kind))
}

/// Validate that a parsed partition path and segment header identify the same partition key.
///
/// Expected path suffix:
/// `<node_id>/<dcq_kind>/<subject>/<payload_lineage_id>/<normalization_profile_id>/seg.<file_id_hex>`.
pub fn validate_header_partition_path(
    header: &SegmentHeader,
    expected: &PartitionKey,
    segment_path: &Path,
) -> Result<()> {
    header.validate_segment_identity()?;

    let file_name = segment_path
        .file_name()
        .ok_or(DcqError::InvalidBinary("segment path has no file name"))?
        .to_str()
        .ok_or(DcqError::Utf8("segment file name"))?;
    let file_id_from_name = parse_segment_file_name(file_name)?;
    if file_id_from_name != header.file_id {
        let expected_file_id = header.file_id;
        return Err(DcqError::HeaderPathMismatch {
            field: "file_id",
            expected: format!("{expected_file_id:012x}"),
            actual: format!("{file_id_from_name:012x}"),
        });
    }

    let norm = segment_path
        .parent()
        .and_then(Path::file_name)
        .and_then(|x| x.to_str())
        .ok_or(DcqError::InvalidBinary(
            "missing normalization_profile_id path component",
        ))?;
    let map = segment_path
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|x| x.to_str())
        .ok_or(DcqError::InvalidBinary(
            "missing payload_lineage_id path component",
        ))?;
    let subject = segment_path
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|x| x.to_str())
        .ok_or(DcqError::InvalidBinary("missing subject path component"))?;
    let dcq_kind = segment_path
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|x| x.to_str())
        .ok_or(DcqError::InvalidBinary("missing dcq_kind path component"))?;
    let node_id = segment_path
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|x| x.to_str())
        .ok_or(DcqError::InvalidBinary("missing node_id path component"))?;

    if node_id != header.identity.node_id {
        return Err(DcqError::HeaderPathMismatch {
            field: "node_id",
            expected: header.identity.node_id.clone(),
            actual: node_id.to_string(),
        });
    }
    if dcq_kind != header.dcq_kind.as_str() {
        return Err(DcqError::HeaderPathMismatch {
            field: "dcq_kind",
            expected: header.dcq_kind.as_str().to_string(),
            actual: dcq_kind.to_string(),
        });
    }
    if subject != header.identity.subject {
        return Err(DcqError::HeaderPathMismatch {
            field: "subject",
            expected: header.identity.subject.clone(),
            actual: subject.to_string(),
        });
    }
    if map != header.identity.payload_lineage_id {
        return Err(DcqError::HeaderPathMismatch {
            field: "payload_lineage_id",
            expected: header.identity.payload_lineage_id.clone(),
            actual: map.to_string(),
        });
    }
    if norm != header.identity.normalization_profile_id {
        return Err(DcqError::HeaderPathMismatch {
            field: "normalization_profile_id",
            expected: header.identity.normalization_profile_id.clone(),
            actual: norm.to_string(),
        });
    }

    if expected.identity != header.identity {
        return Err(DcqError::HeaderPathMismatch {
            field: "partition_identity",
            expected: format!(
                "{}:{}:{}:{}",
                expected.identity.node_id,
                expected.identity.subject,
                expected.identity.payload_lineage_id,
                expected.identity.normalization_profile_id
            ),
            actual: format!(
                "{}:{}:{}:{}",
                header.identity.node_id,
                header.identity.subject,
                header.identity.payload_lineage_id,
                header.identity.normalization_profile_id
            ),
        });
    }
    if expected.dcq_kind != header.dcq_kind {
        return Err(DcqError::HeaderPathMismatch {
            field: "partition_dcq_kind",
            expected: expected.dcq_kind.as_str().to_string(),
            actual: header.dcq_kind.as_str().to_string(),
        });
    }

    Ok(())
}
