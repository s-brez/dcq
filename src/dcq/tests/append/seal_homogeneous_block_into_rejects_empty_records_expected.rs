use super::*;

#[test]
fn seal_homogeneous_block_into_rejects_empty_records_expected() {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 2048,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: true,
        page_size: 4096,
    };
    let mut records_region = Vec::new();
    let mut bytes = Vec::new();

    let err = seal_homogeneous_block_into(
        1,
        1,
        &[],
        limits,
        &mut records_region,
        &mut bytes,
        SealRuntimePolicy::cold_path(),
    )
    .expect_err("empty record batches are invalid");
    assert!(matches!(err, dcq::DcqError::InvalidFormat(_, _)));
}
