use super::*;

#[test]
fn seal_homogeneous_block_into_hot_path_preallocated_expected() {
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
    let mut records_region = Vec::with_capacity(16 * 1024);
    let mut bytes = Vec::with_capacity(64 * 1024);
    let (header, footer) = seal_homogeneous_block_into(
        10,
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
    .expect("hot path preallocated");
    assert_eq!(header.record_count, 1);
    assert_eq!(footer.record_count_copy, 1);
    assert_eq!(bytes.len() as u32, header.block_bytes_total);
}
