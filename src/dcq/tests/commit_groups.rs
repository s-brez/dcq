use dcq::{seal_homogeneous_block, AppendLimits, AppendRecord, RecordKind};

#[test]
fn termination_rules_enforced() {
    let err = seal_homogeneous_block(
        9,
        10,
        &[],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 16 * 1024,
            block_bytes_total_max: 64 * 1024,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect_err("empty commit-group block is invalid");
    assert!(matches!(err, dcq::DcqError::InvalidFormat(_, _)));

    let sealed = seal_homogeneous_block(
        10,
        20,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: b"x".to_vec(),
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 16 * 1024,
            block_bytes_total_max: 64 * 1024,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("seal");
    assert_eq!(sealed.header.group_id, 10);
}
