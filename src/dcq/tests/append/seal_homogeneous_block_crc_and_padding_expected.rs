use super::*;

#[test]
fn seal_homogeneous_block_crc_and_padding_expected() {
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
            payload: vec![1, 2, 3, 4, 5],
            metadata: Some(Default::default()),
        },
        AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: vec![6, 7, 8],
            metadata: Some(Default::default()),
        },
    ];
    let sealed = seal_homogeneous_block(7, 10, &records, limits).expect("seal");
    assert_eq!(sealed.header.record_count, 2);
    assert_eq!(sealed.footer.record_count_copy, 2);
    assert_eq!(sealed.bytes.len() as u32, sealed.header.block_bytes_total);
    assert!(sealed.header.tail_pad_bytes <= 4095);
}
