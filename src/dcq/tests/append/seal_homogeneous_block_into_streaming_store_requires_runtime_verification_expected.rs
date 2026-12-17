use super::*;

#[test]
fn seal_homogeneous_block_into_streaming_store_requires_runtime_verification_expected() {
    let Some(selected_kernel) = supported_non_scalar_crc_kernel() else {
        return;
    };
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: true,
        page_size: 4096,
    };
    let records = vec![AppendRecord {
        kind: RecordKind::NormalizedDbn,
        payload: vec![7u8; 64],
        metadata: Some(Default::default()),
    }];
    let mut records_region = Vec::with_capacity(16 * 1024);
    let mut bytes = Vec::with_capacity(64 * 1024);
    let err = seal_homogeneous_block_into(
        12,
        1,
        &records,
        limits,
        &mut records_region,
        &mut bytes,
        SealRuntimePolicy {
            certified: true,
            warmup_complete: true,
            append_on_async_runtime_worker: false,
            observed_hot_path_syscalls: 0,
            dcq_kind: Some(DcqKind::Candidate),
            selected_crc_kernel_family: Some(selected_kernel),
            streaming_store_cutoff_bytes: 32,
            raw_streaming_store_cutoff_bytes: 0,
            streaming_store_runtime_verified: false,
        },
    )
    .expect_err("enabled streaming-store path must require runtime verification");
    assert!(err
        .to_string()
        .contains("streaming-store cutoff enabled without runtime verification"));
}
