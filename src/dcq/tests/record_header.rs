use dcq::{build_record_bytes, RecordHeader};

#[test]
fn record_header_bounds() {
    let encoded = build_record_bytes(b"abc").expect("build");
    let header = RecordHeader::from_bytes(
        encoded[0..8]
            .try_into()
            .expect("record header prefix is always 8 bytes"),
    )
    .expect("parse header");
    assert_eq!(header.record_len_bytes, 3);
    assert_eq!(header.stride_bytes(), encoded.len());

    let mut invalid = [0u8; 8];
    invalid[4] = 1;
    assert!(RecordHeader::from_bytes(&invalid).is_err());
}
