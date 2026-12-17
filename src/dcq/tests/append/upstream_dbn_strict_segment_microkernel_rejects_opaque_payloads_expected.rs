use super::*;

#[test]
fn upstream_dbn_strict_segment_microkernel_rejects_opaque_payloads_expected() {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 2048,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: true,
        page_size: 0,
    };
    let opaque = b"normalized-dbn-fixture";
    let payloads: [&[u8]; 1] = [opaque.as_slice()];
    let batch = TestNormalizedDbnBatch {
        payloads: &payloads,
    };
    let mut segment_window = vec![0u8; limits.block_bytes_total_max as usize];

    let err = seal_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn(
        1,
        1,
        &batch,
        limits,
        &mut segment_window,
        SealRuntimePolicy::no_bp_hot_path(DcqKind::Candidate),
    )
    .expect_err("opaque payload should not pass strict upstream DBN validation");
    assert!(
        err.to_string().contains("DBN"),
        "unexpected strict upstream DBN error: {err}"
    );
}
