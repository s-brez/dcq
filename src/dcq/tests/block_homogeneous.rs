use dcq::{seal_homogeneous_block, AppendLimits, AppendRecord, RecordKind};

#[test]
fn reject_mixed_kinds() {
    let result = seal_homogeneous_block(
        1,
        1,
        &[
            AppendRecord {
                kind: RecordKind::NormalizedDbn,
                payload: vec![1],
                metadata: Some(Default::default()),
            },
            AppendRecord {
                kind: RecordKind::RawCapture,
                payload: vec![2],
                metadata: Some(Default::default()),
            },
        ],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 16 * 1024,
            block_bytes_total_max: 64 * 1024,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    );
    assert!(result.is_err());
}
