use super::*;

#[test]
fn seal_homogeneous_block_into_certified_precheck_rejects_bytes_growth_before_mutation_expected() {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 2048,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: false,
        page_size: 4096,
    };
    let records = vec![AppendRecord {
        kind: RecordKind::NormalizedDbn,
        payload: vec![1u8; 16],
        metadata: Some(Default::default()),
    }];
    let policy = SealRuntimePolicy {
        certified: true,
        warmup_complete: true,
        append_on_async_runtime_worker: false,
        observed_hot_path_syscalls: 0,
        dcq_kind: Some(DcqKind::Candidate),
        selected_crc_kernel_family: None,
        streaming_store_cutoff_bytes: 0,
        raw_streaming_store_cutoff_bytes: 0,
        streaming_store_runtime_verified: true,
    };

    let mut records_region = vec![0xCA, 0xFE, 0xBA, 0xBE];
    records_region.reserve(512);
    let mut bytes = vec![0x33];
    bytes.shrink_to_fit();
    let records_region_before = records_region.clone();
    let bytes_before = bytes.clone();
    let records_region_capacity_before = records_region.capacity();
    let bytes_capacity_before = bytes.capacity();

    let err = seal_homogeneous_block_into(
        11,
        1,
        &records,
        limits,
        &mut records_region,
        &mut bytes,
        policy,
    )
    .expect_err("certified post-warmup byte buffer growth must fail closed");
    assert!(err
        .to_string()
        .contains("allocations observed on append hot path after warmup"));
    assert_eq!(records_region, records_region_before);
    assert_eq!(bytes, bytes_before);
    assert_eq!(records_region.capacity(), records_region_capacity_before);
    assert_eq!(bytes.capacity(), bytes_capacity_before);
}
