use super::*;

#[test]
fn seal_homogeneous_block_rejects_metadata_nonzero_record_seq_start_expected() {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 2048,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: true,
        page_size: 4096,
    };
    let records = vec![AppendRecord {
        kind: RecordKind::ReplayAdmitRange,
        payload: vec![1u8; 24],
        metadata: Some(Default::default()),
    }];

    seal_homogeneous_block(12, 0, &records, limits).expect("metadata seq start at zero allowed");
    let err = seal_homogeneous_block(12, 9, &records, limits)
        .expect_err("metadata seq start must be zero");
    assert!(err.to_string().contains("hard-stop"));
}
