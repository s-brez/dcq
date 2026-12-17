use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, prepare_new_segment, AppendLimits,
    BarrierBackend, DcqIdentity, DcqKind, PreparedSegment, RuntimeDurabilityAppender,
    RuntimeDurabilityState,
};
use std::path::Path;

pub const MAX_PAYLOAD: u32 = 1024;

// Each example owns a temporary partition. Tiny inputs isolate one boundary per step.
pub fn create_raw(
    root: &Path,
    file_id: u64,
    state: RuntimeDurabilityState,
) -> dcq::Result<(PreparedSegment, RuntimeDurabilityAppender)> {
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.orders",
        alias_payload_lineage_id(b"feed-v1"),
        alias_normalization_profile_id(b"orders-v1"),
    )?;
    let partition = root
        .join(&identity.node_id)
        .join(DcqKind::Raw.as_str())
        .join(&identity.subject)
        .join(&identity.payload_lineage_id)
        .join(&identity.normalization_profile_id);
    let segment = prepare_new_segment(
        &partition,
        DcqKind::Raw,
        file_id,
        0,
        file_id, // Synthetic creation time in nanoseconds.
        2 << 20,
        identity,
    )?;
    let limits = AppendLimits {
        max_record_bytes: MAX_PAYLOAD,
        max_raw_record_bytes: MAX_PAYLOAD,
        records_bytes_max: 8192,
        block_bytes_total_max: 65536,
        require_single_pass_crc32c: true,
        page_size: 0,
    };
    let writer =
        RuntimeDurabilityAppender::new(&segment.path, limits, BarrierBackend::Syscall, state)?;
    Ok((segment, writer))
}
