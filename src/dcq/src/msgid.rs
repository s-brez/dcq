//! Payload identity msg-id and publish header encoding helpers.

use std::fmt;
use std::ops::Deref;

use crate::error::{DcqError, Result};
use crate::layout::RecordKind;

const RECORD_SEQ_ASCII_CAPACITY: usize = 20;
const MSG_ID_HEX_ASCII_LEN: usize = 64;

/// Stack-backed ASCII value for `X-Record-Seq`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordSeqHeaderValue {
    bytes: [u8; RECORD_SEQ_ASCII_CAPACITY],
    start: u8,
}

impl RecordSeqHeaderValue {
    fn from_u64(record_seq: u64) -> Self {
        let mut bytes = [b'0'; RECORD_SEQ_ASCII_CAPACITY];
        let mut cursor = RECORD_SEQ_ASCII_CAPACITY;
        let mut value = record_seq;
        loop {
            cursor -= 1;
            bytes[cursor] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        Self {
            bytes,
            start: cursor as u8,
        }
    }

    /// Return the encoded ASCII representation.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[self.start as usize..])
            .expect("record-seq header must remain ASCII")
    }
}

impl Deref for RecordSeqHeaderValue {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for RecordSeqHeaderValue {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<&str> for RecordSeqHeaderValue {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl fmt::Debug for RecordSeqHeaderValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

/// Stack-backed lowercase-hex value for `X-Msg-Id`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MsgIdHexHeaderValue {
    bytes: [u8; MSG_ID_HEX_ASCII_LEN],
}

impl MsgIdHexHeaderValue {
    fn from_raw(raw: &[u8; 32]) -> Self {
        const HEX: [u8; 16] = *b"0123456789abcdef";
        let mut bytes = [0u8; MSG_ID_HEX_ASCII_LEN];
        for (index, byte) in raw.iter().copied().enumerate() {
            bytes[index * 2] = HEX[(byte >> 4) as usize];
            bytes[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
        }
        Self { bytes }
    }

    pub(crate) fn from_hex_str_unchecked(msg_id_hex: &str) -> Self {
        debug_assert!(validate_msg_id_hex(msg_id_hex).is_ok());
        assert!(
            msg_id_hex.len() == MSG_ID_HEX_ASCII_LEN,
            "msg-id header must be exactly 64 lowercase hex chars"
        );
        let mut bytes = [0u8; MSG_ID_HEX_ASCII_LEN];
        let source = msg_id_hex.as_bytes();
        bytes.copy_from_slice(source);
        Self { bytes }
    }

    /// Parse and validate a lowercase-hex msg-id header value.
    pub fn from_hex_str(msg_id_hex: &str) -> Result<Self> {
        validate_msg_id_hex(msg_id_hex)?;
        Ok(Self::from_hex_str_unchecked(msg_id_hex))
    }

    /// Return the encoded ASCII representation.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes).expect("msg-id header must remain ASCII")
    }
}

impl Deref for MsgIdHexHeaderValue {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for MsgIdHexHeaderValue {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<&str> for MsgIdHexHeaderValue {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl fmt::Debug for MsgIdHexHeaderValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

/// Precomputed msg-id hash context.
#[derive(Debug, Clone)]
pub struct MsgIdContext {
    prefix: blake3::Hasher,
}

impl MsgIdContext {
    /// Build context from canonical identity prefix.
    pub fn new(subject: &str, payload_lineage_id: &str) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(subject.as_bytes());
        hasher.update(&[0x1f]);
        hasher.update(payload_lineage_id.as_bytes());
        hasher.update(&[0x1f]);
        Self { prefix: hasher }
    }

    /// Compute raw msg-id digest from normalized payload bytes.
    pub fn compute_raw(&self, payload: &[u8]) -> [u8; 32] {
        let mut hasher = self.prefix.clone();
        hasher.update(payload);
        *hasher.finalize().as_bytes()
    }
}

/// Compute msg-id raw digest directly.
pub fn compute_payload_identity_hash(
    subject: &str,
    payload_lineage_id: &str,
    payload: &[u8],
) -> [u8; 32] {
    MsgIdContext::new(subject, payload_lineage_id).compute_raw(payload)
}

/// Encode raw digest as lowercase hex.
pub fn encode_msg_id_hex(raw: &[u8; 32]) -> MsgIdHexHeaderValue {
    MsgIdHexHeaderValue::from_raw(raw)
}

/// Encode `X-Record-Seq` as base-10 ASCII.
pub fn encode_record_seq_header(record_seq: u64) -> RecordSeqHeaderValue {
    RecordSeqHeaderValue::from_u64(record_seq)
}

/// Compute publish-time msg-id with raw/quarantine exceptions.
pub fn compute_publish_payload_identity_hash(
    record_kind: RecordKind,
    context: &MsgIdContext,
    payload: &[u8],
) -> [u8; 32] {
    if matches!(record_kind, RecordKind::RawCapture | RecordKind::QuarRaw) {
        return [0u8; 32];
    }
    context.compute_raw(payload)
}

/// Validate strict msg-id encoding shape.
pub fn validate_msg_id_hex(msg_id_hex: &str) -> Result<()> {
    if msg_id_hex.len() != 64 {
        return Err(DcqError::InvalidFormat(
            "msg_id_hex",
            "must be exactly 64 lowercase hex chars",
        ));
    }
    if !msg_id_hex
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(DcqError::InvalidFormat(
            "msg_id_hex",
            "must be lowercase hex",
        ));
    }
    Ok(())
}
