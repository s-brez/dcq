use dcq::{
    seal_homogeneous_block_into, AppendLimits, AppendRecord, DcqError, DcqKind, RecordKind,
    SealRuntimePolicy,
};

#[test]
fn append_hot_path_warmup_predicted_alloc_hard_stop_expected() {
    let records = [AppendRecord {
        kind: RecordKind::NormalizedDbn,
        payload: b"abc".to_vec(),
        metadata: Some(Default::default()),
    }];
    let limits = AppendLimits {
        max_record_bytes: 64,
        max_raw_record_bytes: 64,
        records_bytes_max: 4096,
        block_bytes_total_max: 4096,
        require_single_pass_crc32c: false,
        page_size: 0,
    };
    let mut records_region = Vec::new();
    let mut bytes = Vec::new();

    let err = seal_homogeneous_block_into(
        1,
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
            selected_crc_kernel_family: None,
            streaming_store_cutoff_bytes: 0,
            raw_streaming_store_cutoff_bytes: 0,
            streaming_store_runtime_verified: true,
        },
    )
    .expect_err("predicted post-warmup allocation must hard-stop before buffer growth");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert_eq!(records_region.capacity(), 0);
    assert_eq!(bytes.capacity(), 0);
}
