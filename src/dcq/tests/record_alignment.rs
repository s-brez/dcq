use dcq::RecordHeader;

#[test]
fn padding_rules_enforced() {
    let rh = RecordHeader {
        record_len_bytes: 1,
    };
    assert_eq!(rh.stride_bytes(), 16);

    let rh = RecordHeader {
        record_len_bytes: 8,
    };
    assert_eq!(rh.stride_bytes(), 16);

    let rh = RecordHeader {
        record_len_bytes: 9,
    };
    assert_eq!(rh.stride_bytes(), 24);
}

#[test]
fn record_header_flags_reserved_zero() {
    let header = RecordHeader {
        record_len_bytes: 10,
    };
    let mut bytes = header.to_bytes();
    bytes[4] = 1; // flags
    let err = RecordHeader::from_bytes(&bytes).expect_err("flags must be zero");
    assert!(err.to_string().contains("padding"));
}
