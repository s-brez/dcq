//! Append path primitives: record framing, block sealing, and hot-path guards.

mod copy;
mod crc;
mod dbn;
mod framing;
mod policy;
mod pool;
mod quarantine;
mod record;
mod seal;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::constants::{
    align_up, BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES, DIAG_HEADER_BYTES, QUAR_PREFIX_BYTES,
    RECORD_ALIGN_BYTES,
};
use crate::crc32c::{crc32c_append, crc32c_hardware_available, crc32c_of, CRC32C_TEST_VECTOR};
use crate::error::{DcqError, Result};
use crate::identity::DcqKind;
use crate::layout::{BlockFooter, BlockHeader, RecordHeader, RecordKind};
use crate::tier::{
    validate_quarantine_diag, validate_raw_excluded_from_replay_payload, validate_tier_record_kind,
    QuarantineDiag, QuarantineDiagCode, QuarantineDiagStage,
};

#[cfg(not(target_arch = "x86_64"))]
use std::sync::atomic::{fence, Ordering};

const ZERO_TAIL_PAD_BYTES: [u8; 4096] = [0u8; 4096];
const QUAR_DIAG_MAGIC: u32 = u32::from_le_bytes(*b"OQD3");
const QUAR_DIAG_VERSION: u16 = 1;
const QUAR_DIAG_HEADER_LEN: u16 = DIAG_HEADER_BYTES as u16;

pub(crate) use copy::{
    copy_payload_fused_crc32c, enforce_streaming_store_ordering_fence,
    write_framed_record_fused_crc32c,
};
use copy::{
    streaming_store_cutoff_for_kind, write_trusted_upstream_dbn_frame_fused_crc32c,
    write_upstream_dbn_frame_fused_crc32c,
};
pub use crc::{
    benchmark_crc32c_throughput_gbps, select_crc_kernel_family,
    validate_crc32c_startup_dispatch_and_throughput,
};
use crc::{
    effective_crc_kernel_family, seal_fail_closed_error, seal_hard_stop_error,
    seal_invalid_format_error, FusedRecordWrite,
};
pub(crate) use crc::{
    resolve_crc32c_append_dispatch, validate_single_pass_crc_dispatch, CrcAppendDispatch,
};
use dbn::validate_upstream_dbn_record_header;
pub use dbn::{
    derive_upstream_dbn_payload_metadata, derive_upstream_dbn_record_metadata_at,
    ValidatedUpstreamDbnRecordMetadata,
};
pub use framing::{build_record_bytes, validate_block_crc};
pub use policy::{
    enforce_hot_path_policy, validate_append_thread_isolation,
    validate_page_aligned_durability_boundary, Crc32cThroughputGbps, CrcKernelFamily,
    HotPathDiagnostics, HotPathObservationCounts, SealRuntimePolicy, SealedBlock,
    WriterLivenessMonitor,
};
pub use pool::{
    AppendBufferLease, AppendBufferLeaseLocal, AppendBufferPool, AppendBufferPoolLocal,
};
use quarantine::validate_quarantine_record_payload_parts;
pub use quarantine::{encode_quarantine_payload, QUAR_DIAG_MAX_BYTES};
pub use record::{
    AppendLimits, AppendRecord, AppendRecordMetadata, AppendRecordRef,
    DbnMicrokernelDerivedMetadata, NormalizedDbnPayloadBatch, RawCapturePayloadBatch,
    TrustedNormalizedDbnPayloadBatch,
};
use record::{
    AppendRecordBatchView, AppendRecordView, NormalizedDbnPayloadBatchView,
    RawCapturePayloadBatchView,
};
pub use seal::{
    seal_homogeneous_block, seal_homogeneous_block_into, seal_homogeneous_block_refs_into,
    seal_homogeneous_block_with_policy, seal_normalized_dbn_payload_batch_into,
    seal_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn,
    seal_raw_capture_payload_batch_into, seal_raw_capture_payload_batch_into_segment,
    seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn,
};
pub(crate) use seal::{
    seal_homogeneous_fixed32_payload_batch_into,
    seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn_preplanned,
    TrustedNormalizedDbnSegmentSealPlan,
};
