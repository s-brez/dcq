use super::*;

/// Append-time limits resolved from configuration/profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendLimits {
    /// Maximum normalized record payload bytes.
    pub max_record_bytes: u32,
    /// Maximum raw payload bytes.
    pub max_raw_record_bytes: u32,
    /// Maximum bytes in record region for one block.
    pub records_bytes_max: u32,
    /// Maximum total bytes for one block.
    pub block_bytes_total_max: u32,
    /// Whether single-pass CRC32C is required.
    pub require_single_pass_crc32c: bool,
    /// Page size used for optional terminal tail-pad alignment.
    pub page_size: u32,
}

/// One append record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendRecord {
    /// Record kind.
    pub kind: RecordKind,
    /// Record payload bytes.
    pub payload: Vec<u8>,
    /// Optional normalization-derived metadata carried alongside payload bytes.
    pub metadata: Option<AppendRecordMetadata>,
}

/// Borrowed append record used by runtime hot paths to avoid payload cloning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendRecordRef<'a> {
    /// Record kind.
    pub kind: RecordKind,
    /// Record payload bytes.
    pub payload: &'a [u8],
    /// Optional normalization-derived metadata carried alongside payload bytes.
    pub metadata: Option<AppendRecordMetadata>,
}

/// Borrowed raw-capture payload batch used by runtime hot paths that already
/// retain their payload storage outside DCQ.
/// Keep the indexed payloads and their lengths stable throughout submission.
pub trait RawCapturePayloadBatch {
    /// Number of raw ingress payloads in this batch.
    fn raw_capture_payload_count(&self) -> usize;

    /// Raw ingress payload bytes at `index`.
    fn raw_capture_payload(&self, index: usize) -> &[u8];
}

/// Borrowed NORMALIZED_DBN payload batch used by runtime hot paths that already
/// retain their normalized payload storage outside DCQ.
pub trait NormalizedDbnPayloadBatch {
    /// Number of NORMALIZED_DBN payloads in this batch.
    fn normalized_dbn_payload_count(&self) -> usize;

    /// NORMALIZED_DBN payload bytes at `index`.
    fn normalized_dbn_payload(&self, index: usize) -> &[u8];

    /// Logical normalized record count represented by payload `index`.
    fn normalized_dbn_record_count(&self, _index: usize) -> u32 {
        1
    }
}

/// NORMALIZED_DBN payload batch whose metadata was already derived from the
/// exact payload bytes by the upstream-DBN validator.
///
/// # Safety
///
/// Implementers must return metadata derived from the same immutable payload
/// returned by `normalized_dbn_payload(index)`, after that payload reached its
/// final contents. DCQ may use this metadata to avoid reparsing payload bytes
/// before the fused copy+CRC staging write.
#[allow(unsafe_code)]
pub unsafe trait TrustedNormalizedDbnPayloadBatch: NormalizedDbnPayloadBatch {
    /// Validation-derived metadata for payload `index`.
    fn normalized_dbn_derived_metadata(&self, index: usize) -> DbnMicrokernelDerivedMetadata;
}

impl<'a> From<&'a AppendRecord> for AppendRecordRef<'a> {
    fn from(value: &'a AppendRecord) -> Self {
        Self {
            kind: value.kind,
            payload: value.payload.as_slice(),
            metadata: value.metadata,
        }
    }
}

pub(super) trait AppendRecordView {
    fn kind(&self) -> RecordKind;
    fn payload(&self) -> &[u8];
    fn metadata(&self) -> Option<AppendRecordMetadata>;
}

pub(super) trait AppendRecordBatchView {
    fn len(&self) -> usize;
    fn kind(&self, index: usize) -> RecordKind;
    fn payload(&self, index: usize) -> &[u8];
    fn metadata(&self, index: usize) -> Option<AppendRecordMetadata>;
}

impl<R: AppendRecordView> AppendRecordBatchView for [R] {
    #[inline(always)]
    fn len(&self) -> usize {
        <[R]>::len(self)
    }

    #[inline(always)]
    fn kind(&self, index: usize) -> RecordKind {
        self[index].kind()
    }

    #[inline(always)]
    fn payload(&self, index: usize) -> &[u8] {
        self[index].payload()
    }

    #[inline(always)]
    fn metadata(&self, index: usize) -> Option<AppendRecordMetadata> {
        self[index].metadata()
    }
}

pub(super) struct RawCapturePayloadBatchView<'a, B: RawCapturePayloadBatch + ?Sized>(
    pub(super) &'a B,
);
pub(super) struct NormalizedDbnPayloadBatchView<'a, B: NormalizedDbnPayloadBatch + ?Sized>(
    pub(super) &'a B,
);

impl<B: RawCapturePayloadBatch + ?Sized> AppendRecordBatchView
    for RawCapturePayloadBatchView<'_, B>
{
    #[inline(always)]
    fn len(&self) -> usize {
        self.0.raw_capture_payload_count()
    }

    #[inline(always)]
    fn kind(&self, _index: usize) -> RecordKind {
        RecordKind::RawCapture
    }

    #[inline(always)]
    fn payload(&self, index: usize) -> &[u8] {
        self.0.raw_capture_payload(index)
    }

    #[inline(always)]
    fn metadata(&self, _index: usize) -> Option<AppendRecordMetadata> {
        None
    }
}

impl<B: NormalizedDbnPayloadBatch + ?Sized> AppendRecordBatchView
    for NormalizedDbnPayloadBatchView<'_, B>
{
    #[inline(always)]
    fn len(&self) -> usize {
        self.0.normalized_dbn_payload_count()
    }

    #[inline(always)]
    fn kind(&self, _index: usize) -> RecordKind {
        RecordKind::NormalizedDbn
    }

    #[inline(always)]
    fn payload(&self, index: usize) -> &[u8] {
        self.0.normalized_dbn_payload(index)
    }

    #[inline(always)]
    fn metadata(&self, index: usize) -> Option<AppendRecordMetadata> {
        Some(AppendRecordMetadata {
            record_count: self.0.normalized_dbn_record_count(index),
            ..AppendRecordMetadata::default()
        })
    }
}

impl AppendRecordView for AppendRecord {
    #[inline(always)]
    fn kind(&self) -> RecordKind {
        self.kind
    }

    #[inline(always)]
    fn payload(&self) -> &[u8] {
        self.payload.as_slice()
    }

    #[inline(always)]
    fn metadata(&self) -> Option<AppendRecordMetadata> {
        self.metadata
    }
}

impl AppendRecordView for AppendRecordRef<'_> {
    #[inline(always)]
    fn kind(&self) -> RecordKind {
        self.kind
    }

    #[inline(always)]
    fn payload(&self) -> &[u8] {
        self.payload
    }

    #[inline(always)]
    fn metadata(&self) -> Option<AppendRecordMetadata> {
        self.metadata
    }
}

/// Optional normalization metadata carried with append records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendRecordMetadata {
    /// Number of normalized records represented by this append unit.
    pub record_count: u32,
    /// Normalization-derived flags for the first DBN record in this append unit.
    pub derived_flags: u32,
    /// Normalization-derived filter key for the first DBN record in this append unit.
    pub filter_key64: u64,
    /// Normalization-derived event timestamp for the first DBN record in this append unit.
    pub ts_event_ns: u64,
    /// Normalization-derived instrument id for the first DBN record in this append unit.
    pub instrument_id: u32,
}

impl Default for AppendRecordMetadata {
    fn default() -> Self {
        Self {
            record_count: 1,
            derived_flags: 0,
            filter_key64: 0,
            ts_event_ns: 0,
            instrument_id: 0,
        }
    }
}

/// Metadata derived by the upstream-DBN direct-to-segment microkernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbnMicrokernelDerivedMetadata {
    /// Number of DBN records found in the payload.
    pub record_count: u32,
    /// Total payload bytes validated by the microkernel.
    pub payload_len_bytes: u32,
    /// Normalization-derived flags for the first DBN record in this append unit.
    pub derived_flags: u32,
    /// Normalization-derived filter key for the first DBN record in this append unit.
    pub filter_key64: u64,
    /// Normalization-derived event timestamp for the first DBN record in this append unit.
    pub ts_event_ns: u64,
    /// Normalization-derived instrument id for the first DBN record in this append unit.
    pub instrument_id: u32,
    /// First DBN record type byte.
    pub first_rtype: u8,
    /// First DBN publisher id.
    pub first_publisher_id: u16,
    /// First DBN instrument id.
    pub first_instrument_id: u32,
    /// First DBN `ts_event` value.
    pub first_ts_event_ns: u64,
}
