use super::*;

#[test]
fn seal_homogeneous_block_with_policy_non_certified_hot_path_allocation_hard_stop_expected() {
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
    let err = seal_homogeneous_block_with_policy(
        9,
        1,
        &records,
        limits,
        SealRuntimePolicy {
            certified: false,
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
    .expect_err("post-warmup path must fail when allocation occurs in any runtime mode");
    assert!(err.to_string().contains("hard-stop"));
}
