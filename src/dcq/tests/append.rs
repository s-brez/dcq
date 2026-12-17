use std::thread;
use std::time::Duration;

use dcq::{
    crc32c_of, derive_upstream_dbn_payload_metadata, enforce_hot_path_policy,
    seal_homogeneous_block, seal_homogeneous_block_into, seal_homogeneous_block_with_policy,
    seal_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn, select_crc_kernel_family,
    validate_crc32c_startup_dispatch_and_throughput, AppendBufferPool, AppendBufferPoolLocal,
    AppendLimits, AppendRecord, Crc32cThroughputGbps, CrcKernelFamily, DcqKind,
    HotPathObservationCounts, NormalizedDbnPayloadBatch, RecordHeader, RecordKind,
    SealRuntimePolicy, WriterLivenessMonitor, BLOCK_HEADER_BYTES, DIAG_HEADER_BYTES,
};

fn quarantine_payload(frame_len_bytes: u32, diag_header: [u8; DIAG_HEADER_BYTES]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&frame_len_bytes.to_le_bytes());
    payload.extend_from_slice(&(DIAG_HEADER_BYTES as u32).to_le_bytes());
    payload.extend_from_slice(&vec![1u8; frame_len_bytes as usize]);
    payload.extend_from_slice(&diag_header);
    payload
}

fn quarantine_diag_header(aux0: u64, aux1: u64) -> [u8; DIAG_HEADER_BYTES] {
    let mut header = [0u8; DIAG_HEADER_BYTES];
    header[0..4].copy_from_slice(&u32::from_le_bytes(*b"OQD3").to_le_bytes());
    header[4..6].copy_from_slice(&1u16.to_le_bytes());
    header[6..8].copy_from_slice(&(DIAG_HEADER_BYTES as u16).to_le_bytes());
    header[8..12].copy_from_slice(&1u32.to_le_bytes());
    header[12..16].copy_from_slice(&1u32.to_le_bytes());
    header[16..24].copy_from_slice(&aux0.to_le_bytes());
    header[24..32].copy_from_slice(&aux1.to_le_bytes());
    header
}

fn supported_non_scalar_crc_kernel() -> Option<CrcKernelFamily> {
    match select_crc_kernel_family(false).expect("selection") {
        CrcKernelFamily::K0 => None,
        kernel => Some(kernel),
    }
}

fn dbn_record(rtype: u8, publisher_id: u16, instrument_id: u32, ts_event_ns: u64) -> Vec<u8> {
    let len = match rtype {
        0x00 => 48,
        0x01 => 80,
        0x11 => 56,
        0x14 => 112,
        0x18 => 80,
        0x20..=0x24 => 56,
        _ => panic!("test DBN rtype has no fixed-size helper"),
    };
    let mut out = vec![0u8; len];
    out[0] = (len / 4) as u8;
    out[1] = rtype;
    out[2..4].copy_from_slice(&publisher_id.to_le_bytes());
    out[4..8].copy_from_slice(&instrument_id.to_le_bytes());
    out[8..16].copy_from_slice(&ts_event_ns.to_le_bytes());
    out
}

fn dbn_record_with_extra_tail(
    rtype: u8,
    publisher_id: u16,
    instrument_id: u32,
    ts_event_ns: u64,
    extra_bytes: usize,
) -> Vec<u8> {
    let mut out = dbn_record(rtype, publisher_id, instrument_id, ts_event_ns);
    assert_eq!(extra_bytes % 4, 0);
    out.resize(out.len() + extra_bytes, 0);
    out[0] = (out.len() / 4) as u8;
    out
}

struct TestNormalizedDbnBatch<'a> {
    payloads: &'a [&'a [u8]],
}

impl NormalizedDbnPayloadBatch for TestNormalizedDbnBatch<'_> {
    fn normalized_dbn_payload_count(&self) -> usize {
        self.payloads.len()
    }

    fn normalized_dbn_payload(&self, index: usize) -> &[u8] {
        self.payloads[index]
    }
}

struct CountedNormalizedDbnBatch<'a> {
    payloads: &'a [&'a [u8]],
    counts: &'a [u32],
}

impl NormalizedDbnPayloadBatch for CountedNormalizedDbnBatch<'_> {
    fn normalized_dbn_payload_count(&self) -> usize {
        self.payloads.len()
    }

    fn normalized_dbn_payload(&self, index: usize) -> &[u8] {
        self.payloads[index]
    }

    fn normalized_dbn_record_count(&self, index: usize) -> u32 {
        self.counts[index]
    }
}
#[path = "append/append_buffer_pool_exhaustion_hard_stop_expected.rs"]
mod append_buffer_pool_exhaustion_hard_stop_expected;
#[path = "append/append_buffer_pool_hot_path_lock_forbidden_expected.rs"]
mod append_buffer_pool_hot_path_lock_forbidden_expected;
#[path = "append/append_buffer_pool_local_roundtrip_expected.rs"]
mod append_buffer_pool_local_roundtrip_expected;
#[path = "append/crc32c_startup_dispatch_rejects_unsupported_kernel_expected.rs"]
mod crc32c_startup_dispatch_rejects_unsupported_kernel_expected;
#[path = "append/crc32c_startup_dispatch_requires_kernel_selection_expected.rs"]
mod crc32c_startup_dispatch_requires_kernel_selection_expected;
#[path = "append/crc32c_startup_throughput_gate_enforced_expected.rs"]
mod crc32c_startup_throughput_gate_enforced_expected;
#[path = "append/crc_kernel_selection_runs_expected.rs"]
mod crc_kernel_selection_runs_expected;
#[path = "append/hot_path_policy_post_warmup_enforced_all_runs_expected.rs"]
mod hot_path_policy_post_warmup_enforced_all_runs_expected;
#[path = "append/seal_homogeneous_block_accepts_quarantine_diag_aux0_group_id_expected.rs"]
mod seal_homogeneous_block_accepts_quarantine_diag_aux0_group_id_expected;
#[path = "append/seal_homogeneous_block_accepts_quarantine_diag_aux0_source_group_expected.rs"]
mod seal_homogeneous_block_accepts_quarantine_diag_aux0_source_group_expected;
#[path = "append/seal_homogeneous_block_accepts_quarantine_diag_aux0_unknown_expected.rs"]
mod seal_homogeneous_block_accepts_quarantine_diag_aux0_unknown_expected;
#[path = "append/seal_homogeneous_block_crc_and_padding_expected.rs"]
mod seal_homogeneous_block_crc_and_padding_expected;
#[path = "append/seal_homogeneous_block_data_requires_metadata_carrier_expected.rs"]
mod seal_homogeneous_block_data_requires_metadata_carrier_expected;
#[path = "append/seal_homogeneous_block_data_requires_positive_metadata_record_count_expected.rs"]
mod seal_homogeneous_block_data_requires_positive_metadata_record_count_expected;
#[path = "append/seal_homogeneous_block_into_certified_precheck_rejects_bytes_growth_before_mutation_expected.rs"]
mod seal_homogeneous_block_into_certified_precheck_rejects_bytes_growth_before_mutation_expected;
#[path = "append/seal_homogeneous_block_into_certified_precheck_rejects_growth_before_mutation_expected.rs"]
mod seal_homogeneous_block_into_certified_precheck_rejects_growth_before_mutation_expected;
#[path = "append/seal_homogeneous_block_into_control_lane_policy_hints_do_not_add_writer_work_expected.rs"]
mod seal_homogeneous_block_into_control_lane_policy_hints_do_not_add_writer_work_expected;
#[path = "append/seal_homogeneous_block_into_hot_path_fail_closed_on_allocation_expected.rs"]
mod seal_homogeneous_block_into_hot_path_fail_closed_on_allocation_expected;
#[path = "append/seal_homogeneous_block_into_hot_path_preallocated_expected.rs"]
mod seal_homogeneous_block_into_hot_path_preallocated_expected;
#[path = "append/seal_homogeneous_block_into_rejects_empty_records_expected.rs"]
mod seal_homogeneous_block_into_rejects_empty_records_expected;
#[path = "append/seal_homogeneous_block_into_streaming_store_requires_runtime_verification_expected.rs"]
mod seal_homogeneous_block_into_streaming_store_requires_runtime_verification_expected;
#[path = "append/seal_homogeneous_block_into_streaming_store_verified_expected.rs"]
mod seal_homogeneous_block_into_streaming_store_verified_expected;
#[path = "append/seal_homogeneous_block_rejects_metadata_nonzero_record_seq_start_expected.rs"]
mod seal_homogeneous_block_rejects_metadata_nonzero_record_seq_start_expected;
#[path = "append/seal_homogeneous_block_rejects_mixed_kinds_expected.rs"]
mod seal_homogeneous_block_rejects_mixed_kinds_expected;
#[path = "append/seal_homogeneous_block_rejects_quarantine_diag_aux1_nonzero_expected.rs"]
mod seal_homogeneous_block_rejects_quarantine_diag_aux1_nonzero_expected;
#[path = "append/seal_homogeneous_block_rejects_quarantine_diag_header_len_expected.rs"]
mod seal_homogeneous_block_rejects_quarantine_diag_header_len_expected;
#[path = "append/seal_homogeneous_block_rejects_quarantine_diag_header_version_expected.rs"]
mod seal_homogeneous_block_rejects_quarantine_diag_header_version_expected;
#[path = "append/seal_homogeneous_block_rejects_quarantine_diag_magic_mismatch_expected.rs"]
mod seal_homogeneous_block_rejects_quarantine_diag_magic_mismatch_expected;
#[path = "append/seal_homogeneous_block_rejects_quarantine_diag_too_small_expected.rs"]
mod seal_homogeneous_block_rejects_quarantine_diag_too_small_expected;
#[path = "append/seal_homogeneous_block_rejects_quarantine_prefix_mismatch_expected.rs"]
mod seal_homogeneous_block_rejects_quarantine_prefix_mismatch_expected;
#[path = "append/seal_homogeneous_block_with_policy_hot_path_fail_closed_on_allocation_expected.rs"]
mod seal_homogeneous_block_with_policy_hot_path_fail_closed_on_allocation_expected;
#[path = "append/seal_homogeneous_block_with_policy_non_certified_hot_path_allocation_hard_stop_expected.rs"]
mod seal_homogeneous_block_with_policy_non_certified_hot_path_allocation_hard_stop_expected;
#[path = "append/seal_homogeneous_block_with_policy_rejects_raw_for_base_tier_expected.rs"]
mod seal_homogeneous_block_with_policy_rejects_raw_for_base_tier_expected;
#[path = "append/seal_rejects_unsupported_startup_selected_crc_dispatch_expected.rs"]
mod seal_rejects_unsupported_startup_selected_crc_dispatch_expected;
#[path = "append/seal_requires_startup_selected_crc_dispatch_in_certified_hot_path_expected.rs"]
mod seal_requires_startup_selected_crc_dispatch_in_certified_hot_path_expected;
#[path = "append/seal_uses_startup_selected_crc_dispatch_expected.rs"]
mod seal_uses_startup_selected_crc_dispatch_expected;
#[path = "append/upstream_dbn_microkernel_rejects_fixed_rtype_extra_tail_expected.rs"]
mod upstream_dbn_microkernel_rejects_fixed_rtype_extra_tail_expected;
#[path = "append/upstream_dbn_microkernel_rejects_missing_market_identity_for_required_rtypes_expected.rs"]
mod upstream_dbn_microkernel_rejects_missing_market_identity_for_required_rtypes_expected;
#[path = "append/upstream_dbn_strict_path_preserves_multi_dbn_payload_boundary_expected.rs"]
mod upstream_dbn_strict_path_preserves_multi_dbn_payload_boundary_expected;
#[path = "append/upstream_dbn_strict_rejects_late_invalid_payload_expected.rs"]
mod upstream_dbn_strict_rejects_late_invalid_payload_expected;
#[path = "append/upstream_dbn_strict_segment_microkernel_derives_metadata_and_crc_expected.rs"]
mod upstream_dbn_strict_segment_microkernel_derives_metadata_and_crc_expected;
#[path = "append/upstream_dbn_strict_segment_microkernel_rejects_opaque_payloads_expected.rs"]
mod upstream_dbn_strict_segment_microkernel_rejects_opaque_payloads_expected;
#[path = "append/writer_liveness_timeout_enforced_expected.rs"]
mod writer_liveness_timeout_enforced_expected;
