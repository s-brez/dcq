//! DCQ identity, path-safety, and partition-key helpers.

use crate::error::{DcqError, Result};

const NODE_ID_MAX: usize = 128;
const SUBJECT_MAX: usize = 128;
const LINEAGE_PROFILE_MAX: usize = 240;

/// DCQ tier kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DcqKind {
    /// Raw ingress tier.
    Raw = 0,
    /// Normalized candidate/replay-admission log.
    Candidate = 1,
    /// Quarantine tier.
    Quarantine = 2,
}

impl DcqKind {
    /// Stable string form used in partition paths.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Candidate => "candidate",
            Self::Quarantine => "quarantine",
        }
    }
}

impl core::str::FromStr for DcqKind {
    type Err = DcqError;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "raw" => Ok(Self::Raw),
            "candidate" => Ok(Self::Candidate),
            "quarantine" => Ok(Self::Quarantine),
            _ => Err(DcqError::InvalidFormat(
                "dcq_kind",
                "expected raw|candidate|quarantine",
            )),
        }
    }
}

/// Path-safe identity tuple carried by segment headers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DcqIdentity {
    /// Node id.
    pub node_id: String,
    /// Path-safe subject.
    pub subject: String,
    /// Path-safe payload lineage identifier.
    pub payload_lineage_id: String,
    /// Path-safe normalization profile identifier.
    pub normalization_profile_id: String,
}

impl DcqIdentity {
    /// Construct and validate a path-safe identity tuple.
    pub fn new(
        node_id: impl Into<String>,
        subject: impl Into<String>,
        payload_lineage_id: impl Into<String>,
        normalization_profile_id: impl Into<String>,
    ) -> Result<Self> {
        let node_id = node_id.into();
        let subject = subject.into();
        let payload_lineage_id = payload_lineage_id.into();
        let normalization_profile_id = normalization_profile_id.into();

        validate_node_id(&node_id)?;
        validate_subject(&subject)?;
        validate_lineage_profile_identifier(&payload_lineage_id, "payload_lineage_id")?;
        validate_lineage_profile_identifier(&normalization_profile_id, "normalization_profile_id")?;

        Ok(Self {
            node_id,
            subject,
            payload_lineage_id,
            normalization_profile_id,
        })
    }

    /// Compute `stream_identity_hash = blake3(subject || 0x1f || payload_lineage_id || 0x1f || normalization_profile_id)`.
    pub fn partition_hash(&self) -> [u8; 32] {
        stream_identity_hash(
            &self.subject,
            &self.payload_lineage_id,
            &self.normalization_profile_id,
        )
    }
}

/// Fully-qualified partition key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PartitionKey {
    /// Identity tuple.
    pub identity: DcqIdentity,
    /// Tier kind.
    pub dcq_kind: DcqKind,
}

impl PartitionKey {
    /// Build a validated partition key.
    pub fn new(identity: DcqIdentity, dcq_kind: DcqKind) -> Self {
        Self { identity, dcq_kind }
    }
}

/// Return true when `component` is a case-insensitive Windows reserved device name.
pub fn is_windows_reserved_device(component: &str) -> bool {
    let upper = component.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validate path-safe node id rules.
pub fn validate_node_id(node_id: &str) -> Result<()> {
    if node_id.is_empty() {
        return Err(DcqError::Empty("node_id"));
    }
    if node_id.len() > NODE_ID_MAX {
        return Err(DcqError::TooLong {
            field: "node_id",
            len: node_id.len(),
            max: NODE_ID_MAX,
        });
    }
    if !node_id.is_ascii() {
        return Err(DcqError::NonAscii("node_id"));
    }
    if node_id == "." || node_id == ".." {
        return Err(DcqError::InvalidFormat(
            "node_id",
            "traversal forms are forbidden",
        ));
    }
    if node_id.ends_with(' ') || node_id.ends_with('.') {
        return Err(DcqError::InvalidFormat(
            "node_id",
            "trailing dot or space is forbidden",
        ));
    }
    if is_windows_reserved_device(node_id) {
        return Err(DcqError::ReservedDeviceName(node_id.to_string()));
    }
    for ch in node_id.chars() {
        let ok = ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-';
        if !ok {
            return Err(DcqError::InvalidFormat(
                "node_id",
                "expected [a-z0-9-]+ and lowercase only",
            ));
        }
    }
    Ok(())
}

/// Validate subject grammar and ASCII/path-safety requirements.
pub fn validate_subject(subject: &str) -> Result<()> {
    if subject.is_empty() {
        return Err(DcqError::Empty("subject"));
    }
    if subject.len() > SUBJECT_MAX {
        return Err(DcqError::TooLong {
            field: "subject",
            len: subject.len(),
            max: SUBJECT_MAX,
        });
    }
    if !subject.is_ascii() {
        return Err(DcqError::NonAscii("subject"));
    }
    if subject.contains(char::is_whitespace)
        || subject.contains('*')
        || subject.contains('>')
        || subject.contains('/')
        || subject.contains('\\')
    {
        return Err(DcqError::InvalidFormat(
            "subject",
            "contains forbidden characters",
        ));
    }
    if subject.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(DcqError::InvalidFormat(
            "subject",
            "must use printable ASCII bytes 0x21..0x7e",
        ));
    }

    let parts: Vec<&str> = subject.split('.').collect();
    if parts.len() != 3 {
        return Err(DcqError::InvalidFormat(
            "subject",
            "expected exactly 3 dot-separated parts",
        ));
    }
    let prefix = parts[0];
    let middle = parts[1];
    let surface = parts[2];

    if !is_lower_alnum_underscore(surface) {
        return Err(DcqError::InvalidFormat(
            "subject",
            "surface must match [a-z0-9_]+",
        ));
    }
    match prefix {
        "md" | "mdbe" | "mdlr" | "mdctl" | "nw" | "nwctl" => {
            if !is_upper_alnum_underscore(middle) {
                return Err(DcqError::InvalidFormat(
                    "subject",
                    "venue/source must match [A-Z0-9_]+",
                ));
            }
        }
        "nwf" | "nws" => {
            if !is_lower_alnum_underscore(middle) {
                return Err(DcqError::InvalidFormat(
                    "subject",
                    "profile must match [a-z0-9_]+",
                ));
            }
        }
        _ => {
            return Err(DcqError::InvalidFormat(
                "subject",
                "unknown prefix, expected md|mdbe|mdlr|mdctl|nw|nwctl|nwf|nws",
            ));
        }
    }
    Ok(())
}

/// Validate payload-lineage or normalization-profile identifier format.
pub fn validate_lineage_profile_identifier(value: &str, field: &'static str) -> Result<()> {
    if value.is_empty() {
        return Err(DcqError::Empty(field));
    }
    if value.len() > LINEAGE_PROFILE_MAX {
        return Err(DcqError::TooLong {
            field,
            len: value.len(),
            max: LINEAGE_PROFILE_MAX,
        });
    }
    if !value.is_ascii() {
        return Err(DcqError::NonAscii(field));
    }
    if value == "." || value == ".." {
        return Err(DcqError::InvalidFormat(
            field,
            "traversal forms are forbidden",
        ));
    }
    if value.ends_with(' ') || value.ends_with('.') {
        return Err(DcqError::InvalidFormat(
            field,
            "trailing dot or space is forbidden",
        ));
    }
    if is_windows_reserved_device(value) {
        return Err(DcqError::ReservedDeviceName(value.to_string()));
    }

    for ch in value.chars() {
        if ch.is_ascii_uppercase() {
            return Err(DcqError::InvalidFormat(
                field,
                "uppercase characters are forbidden",
            ));
        }
        if ch.is_ascii_whitespace() || "<>:\"/\\|?*".contains(ch) {
            return Err(DcqError::InvalidFormat(
                field,
                "contains forbidden path characters",
            ));
        }
        if !(0x21..=0x7e).contains(&(ch as u32)) {
            return Err(DcqError::InvalidFormat(
                field,
                "must use printable ASCII bytes 0x21..0x7e",
            ));
        }
    }
    Ok(())
}

/// Validate that payload lineage is pre-aliased (`mv2-<32 lowercase hex>`).
pub fn validate_prealiased_payload_lineage_id(payload_lineage_id: &str) -> Result<()> {
    validate_lineage_profile_identifier(payload_lineage_id, "payload_lineage_id")?;
    validate_alias_form(payload_lineage_id, "mv2-", "payload_lineage_id")
}

/// Validate that normalization profile is pre-aliased (`nv2-<32 lowercase hex>`).
pub fn validate_prealiased_normalization_profile_id(normalization_profile_id: &str) -> Result<()> {
    validate_lineage_profile_identifier(normalization_profile_id, "normalization_profile_id")?;
    validate_alias_form(normalization_profile_id, "nv2-", "normalization_profile_id")
}

/// Derive control-plane alias for logical payload-lineage bytes.
pub fn alias_payload_lineage_id(original: &[u8]) -> String {
    alias_with_prefix("mv2-", original)
}

/// Derive control-plane alias for logical normalization-profile bytes.
pub fn alias_normalization_profile_id(original: &[u8]) -> String {
    alias_with_prefix("nv2-", original)
}

/// Compute `stream_identity_hash`.
pub fn stream_identity_hash(
    subject: &str,
    payload_lineage_id: &str,
    normalization_profile_id: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(subject.as_bytes());
    hasher.update(&[0x1f]);
    hasher.update(payload_lineage_id.as_bytes());
    hasher.update(&[0x1f]);
    hasher.update(normalization_profile_id.as_bytes());
    *hasher.finalize().as_bytes()
}

fn alias_with_prefix(prefix: &str, original: &[u8]) -> String {
    let hash = blake3::hash(original);
    let hex = hash.to_hex();
    format!("{prefix}{}", &hex[..32])
}

fn validate_alias_form(value: &str, prefix: &'static str, field: &'static str) -> Result<()> {
    if !value.starts_with(prefix) {
        return Err(DcqError::InvalidFormat(
            field,
            "must use pre-aliased prefix",
        ));
    }
    let suffix = &value[prefix.len()..];
    if suffix.len() != 32 {
        return Err(DcqError::InvalidFormat(
            field,
            "alias suffix must be exactly 32 lowercase hex chars",
        ));
    }
    if !suffix
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(DcqError::InvalidFormat(
            field,
            "alias suffix must be lowercase hex",
        ));
    }
    Ok(())
}

fn is_upper_alnum_underscore(input: &str) -> bool {
    !input.is_empty()
        && input
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn is_lower_alnum_underscore(input: &str) -> bool {
    !input.is_empty()
        && input
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}
