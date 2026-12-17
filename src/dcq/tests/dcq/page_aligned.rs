use dcq::{
    seal_homogeneous_block, validate_page_aligned_durability_boundary, AppendLimits, AppendRecord,
    RecordKind,
};

#[test]
fn tail_pad_page_aligned() {
    let block = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: vec![7u8; 300],
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 4096,
            max_raw_record_bytes: 4096,
            records_bytes_max: 8192,
            block_bytes_total_max: 1 << 20,
            require_single_pass_crc32c: true,
            page_size: 4096,
        },
    )
    .expect("seal");

    assert_eq!(
        block.bytes.len() % 4096,
        0,
        "terminal durability boundary must be page-aligned"
    );
    validate_page_aligned_durability_boundary(block.bytes.len() as u64, 4096)
        .expect("page aligned");
}
