use dcq::{seal_homogeneous_block, AppendLimits, AppendRecord, RecordKind};

#[test]
fn fit_rules_enforced() {
    let ok = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: vec![1; 32],
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 64,
            max_raw_record_bytes: 64,
            records_bytes_max: 256,
            block_bytes_total_max: 512,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    );
    assert!(ok.is_ok());

    let too_large = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: vec![1; 65],
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 64,
            max_raw_record_bytes: 64,
            records_bytes_max: 256,
            block_bytes_total_max: 512,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    );
    assert!(too_large.is_err());
}
