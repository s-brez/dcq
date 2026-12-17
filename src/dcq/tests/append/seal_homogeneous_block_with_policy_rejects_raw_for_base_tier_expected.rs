use super::*;

#[test]
fn seal_homogeneous_block_with_policy_rejects_raw_for_base_tier_expected() {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: true,
        page_size: 4096,
    };
    let records = vec![AppendRecord {
        kind: RecordKind::RawCapture,
        payload: vec![1u8; 32],
        metadata: Some(Default::default()),
    }];
    let err = seal_homogeneous_block_with_policy(
        11,
        1,
        &records,
        limits,
        SealRuntimePolicy {
            certified: false,
            warmup_complete: false,
            append_on_async_runtime_worker: false,
            observed_hot_path_syscalls: 0,
            dcq_kind: Some(DcqKind::Candidate),
            selected_crc_kernel_family: None,
            streaming_store_cutoff_bytes: 0,
            raw_streaming_store_cutoff_bytes: 0,
            streaming_store_runtime_verified: true,
        },
    )
    .expect_err("normalized candidate log must reject raw ingress records");
    assert!(err.to_string().contains("hard-stop"));
}
