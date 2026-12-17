use super::*;

#[test]
fn seal_homogeneous_block_into_hot_path_fail_closed_on_allocation_expected() {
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
        payload: vec![1u8; 64],
        metadata: Some(Default::default()),
    }];
    let mut records_region = Vec::new();
    let mut bytes = Vec::new();
    let err = seal_homogeneous_block_into(
        9,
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
            dcq_kind: None,
            selected_crc_kernel_family: Some(selected_kernel),
            streaming_store_cutoff_bytes: 0,
            raw_streaming_store_cutoff_bytes: 0,
            streaming_store_runtime_verified: true,
        },
    )
    .expect_err("post-warmup certified path must fail when allocation occurs");
    assert!(err.to_string().contains("hard-stop"));
}
