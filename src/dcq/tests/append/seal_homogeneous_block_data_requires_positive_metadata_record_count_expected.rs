use super::*;

#[test]
fn seal_homogeneous_block_data_requires_positive_metadata_record_count_expected() {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 2048,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: true,
        page_size: 4096,
    };
    let records = vec![AppendRecord {
        kind: RecordKind::NormalizedDbn,
        payload: vec![9, 8, 7, 6],
        metadata: Some(dcq::AppendRecordMetadata {
            record_count: 0,
            ..dcq::AppendRecordMetadata::default()
        }),
    }];
    let err = seal_homogeneous_block(7, 1, &records, limits)
        .expect_err("NORMALIZED_DBN append metadata requires record_count > 0");
    assert!(err.to_string().contains("hard-stop"));
}
