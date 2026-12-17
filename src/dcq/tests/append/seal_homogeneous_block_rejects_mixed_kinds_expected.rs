use super::*;

#[test]
fn seal_homogeneous_block_rejects_mixed_kinds_expected() {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 2048,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: true,
        page_size: 4096,
    };
    let records = vec![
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
    ];
    assert!(seal_homogeneous_block(1, 1, &records, limits).is_err());
}
