use dcq::BlockFooter;

#[test]
fn block_footer_valid() {
    let footer = BlockFooter {
        block_bytes_total_copy: 208,
        record_count_copy: 3,
        block_crc32c: 0x1122_3344,
    };
    let bytes = footer.to_bytes().expect("serialize");
    let parsed = BlockFooter::from_bytes(&bytes).expect("parse");
    assert_eq!(parsed, footer);
}

#[test]
fn block_footer_crc_failure_detected() {
    let footer = BlockFooter {
        block_bytes_total_copy: 208,
        record_count_copy: 3,
        block_crc32c: 0x1122_3344,
    };
    let mut bytes = footer.to_bytes().expect("serialize");
    bytes[8] ^= 0xFF;
    let err = BlockFooter::from_bytes(&bytes).expect_err("crc should fail");
    assert!(err.to_string().contains("crc mismatch"));
}
