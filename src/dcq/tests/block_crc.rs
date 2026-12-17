use dcq::{crc32c_of, seal_homogeneous_block, AppendLimits, AppendRecord, RecordKind};

#[test]
fn single_pass_crc() {
    let sealed = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: b"crc".to_vec(),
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
    assert_eq!(
        sealed.footer.block_crc32c,
        crc32c_of(&sealed.records_region)
    );
    assert_eq!(
        sealed.footer.block_bytes_total_copy,
        sealed.header.block_bytes_total
    );
    assert_eq!(sealed.footer.record_count_copy, sealed.header.record_count);
}
