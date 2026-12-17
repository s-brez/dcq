//! Committed-only tailer and transport handshake helpers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{Error, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use memmap2::{Mmap, MmapOptions};
#[cfg(unix)]
use nix::fcntl::{fcntl, FcntlArg};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::fd::AsRawFd;

use crate::constants::{BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES, DATA_START};
use crate::error::{DcqError, Result};
use crate::identity::{validate_lineage_profile_identifier, validate_node_id, validate_subject};
use crate::layout::{BlockFooter, BlockHeader};
use crate::msgid::{
    encode_record_seq_header, validate_msg_id_hex, MsgIdHexHeaderValue, RecordSeqHeaderValue,
};

const COMMITTED_TAILER_BLOCK_BYTES_TOTAL_MAX_DEFAULT: usize = 128 * 1024;

/// Transport profile capabilities exchanged at startup.
mod committed;
mod contracts;
mod headers;

pub use committed::TailerCommitted;
pub use contracts::*;
pub use headers::*;

fn canonical_manifest_json(manifest: &TransportCapabilityManifest) -> Value {
    json!({
        "transport_capability_epoch": manifest.transport_capability_epoch,
        "transport_optional_capabilities": manifest.transport_optional_capabilities,
        "transport_profile_id": manifest.transport_profile_id,
        "transport_profile_version": manifest.transport_profile_version,
        "transport_required_capabilities": manifest.transport_required_capabilities,
    })
}

fn validate_jetstream_profile_identity(
    transport_profile_id: &str,
    transport_profile_version: u64,
) -> Result<()> {
    if transport_profile_id != "jetstream.v1" {
        return Err(DcqError::FailClosed(
            "jetstream stream-config attestation requires transport_profile_id=jetstream.v1",
        ));
    }
    if transport_profile_version == 0 {
        return Err(DcqError::InvalidFormat(
            "transport_profile_version",
            "must be > 0",
        ));
    }
    Ok(())
}

fn validate_capability_list_sorted_unique(capabilities: &[String]) -> Result<()> {
    let mut prev = "";
    let mut seen = HashSet::new();
    for capability in capabilities {
        if capability.is_empty()
            || !capability.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
            })
        {
            return Err(DcqError::InvalidFormat(
                "transport_capabilities",
                "must be lowercase ASCII ids",
            ));
        }
        if capability.as_str() < prev {
            return Err(DcqError::InvalidFormat(
                "transport_capabilities",
                "must be sorted",
            ));
        }
        if !seen.insert(capability.as_str()) {
            return Err(DcqError::InvalidFormat(
                "transport_capabilities",
                "must be unique",
            ));
        }
        prev = capability.as_str();
    }
    Ok(())
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn decode_base64_exact<const N: usize>(value: &str, field: &'static str) -> Result<[u8; N]> {
    let decoded = BASE64_STANDARD
        .decode(value.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(value.as_bytes()))
        .map_err(|_| DcqError::InvalidFormat(field, "must be valid base64"))?;
    decoded.try_into().map_err(|_| {
        DcqError::InvalidFormat(field, "decoded base64 length does not match expected size")
    })
}

fn map_committed_read_io_error(err: Error) -> DcqError {
    #[cfg(unix)]
    {
        if err.raw_os_error() == Some(nix::libc::EIO) {
            return DcqError::HardStop("committed-byte read fault treated as CORRUPT_COMMITTED");
        }
    }
    if err.kind() == ErrorKind::UnexpectedEof {
        return DcqError::HardStop("committed-byte read fault treated as CORRUPT_COMMITTED");
    }
    DcqError::Io(err)
}

#[cfg(unix)]
fn read_exact_at(file: &File, mut out: &mut [u8], mut offset: u64) -> Result<()> {
    use std::os::unix::fs::FileExt;

    while !out.is_empty() {
        let read = file
            .read_at(out, offset)
            .map_err(map_committed_read_io_error)?;
        if read == 0 {
            return Err(map_committed_read_io_error(Error::new(
                ErrorKind::UnexpectedEof,
                "unexpected EOF while reading committed block",
            )));
        }
        offset = offset.saturating_add(read as u64);
        out = &mut out[read..];
    }

    Ok(())
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut out: &mut [u8], mut offset: u64) -> Result<()> {
    use std::os::windows::fs::FileExt;

    while !out.is_empty() {
        let read = file
            .seek_read(out, offset)
            .map_err(map_committed_read_io_error)?;
        if read == 0 {
            return Err(map_committed_read_io_error(Error::new(
                ErrorKind::UnexpectedEof,
                "unexpected EOF while reading committed block",
            )));
        }
        offset = offset.saturating_add(read as u64);
        out = &mut out[read..];
    }

    Ok(())
}
