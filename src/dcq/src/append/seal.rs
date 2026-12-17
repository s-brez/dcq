use super::*;

mod homogeneous;
mod normalized;
mod raw;

use homogeneous::seal_homogeneous_block_view_into;
pub(crate) use homogeneous::seal_homogeneous_fixed32_payload_batch_into;
pub use normalized::{
    seal_normalized_dbn_payload_batch_into,
    seal_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn,
    seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn,
};
pub(crate) use normalized::{
    seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn_preplanned,
    TrustedNormalizedDbnSegmentSealPlan,
};
pub use raw::{seal_raw_capture_payload_batch_into, seal_raw_capture_payload_batch_into_segment};

/// Build and seal a homogeneous block.
pub fn seal_homogeneous_block(
    group_id: u64,
    record_seq_start: u64,
    records: &[AppendRecord],
    limits: AppendLimits,
) -> Result<SealedBlock> {
    seal_homogeneous_block_with_policy(
        group_id,
        record_seq_start,
        records,
        limits,
        SealRuntimePolicy::cold_path(),
    )
}
/// Build and seal a homogeneous block with an explicit runtime policy.
pub fn seal_homogeneous_block_with_policy(
    group_id: u64,
    record_seq_start: u64,
    records: &[AppendRecord],
    limits: AppendLimits,
    runtime_policy: SealRuntimePolicy,
) -> Result<SealedBlock> {
    let mut records_region = Vec::new();
    let mut bytes = Vec::new();
    let (header, footer) = seal_homogeneous_block_into(
        group_id,
        record_seq_start,
        records,
        limits,
        &mut records_region,
        &mut bytes,
        runtime_policy,
    )?;
    Ok(SealedBlock {
        header,
        records_region,
        footer,
        bytes,
    })
}

/// Build and seal a homogeneous block into caller-provided buffers.
///
/// When `runtime_policy.warmup_complete=true`, this function enforces
/// append-local fail-stop guards (no post-warmup allocations).
pub fn seal_homogeneous_block_into(
    group_id: u64,
    record_seq_start: u64,
    records: &[AppendRecord],
    limits: AppendLimits,
    records_region: &mut Vec<u8>,
    bytes: &mut Vec<u8>,
    runtime_policy: SealRuntimePolicy,
) -> Result<(BlockHeader, BlockFooter)> {
    seal_homogeneous_block_view_into(
        group_id,
        record_seq_start,
        records,
        limits,
        records_region,
        bytes,
        runtime_policy,
    )
}

/// Build and seal a homogeneous block from borrowed records into caller-provided
/// buffers.
pub fn seal_homogeneous_block_refs_into(
    group_id: u64,
    record_seq_start: u64,
    records: &[AppendRecordRef<'_>],
    limits: AppendLimits,
    records_region: &mut Vec<u8>,
    bytes: &mut Vec<u8>,
    runtime_policy: SealRuntimePolicy,
) -> Result<(BlockHeader, BlockFooter)> {
    seal_homogeneous_block_view_into(
        group_id,
        record_seq_start,
        records,
        limits,
        records_region,
        bytes,
        runtime_policy,
    )
}
