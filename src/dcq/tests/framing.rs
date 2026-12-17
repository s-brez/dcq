use dcq::{build_record_bytes, RecordHeader};

#[test]
fn splitting_deterministic_enforced() {
    let payload = b"deterministic-frame";
    let a = build_record_bytes(payload).expect("frame a");
    let b = build_record_bytes(payload).expect("frame b");
    assert_eq!(a, b);

    let header = RecordHeader::from_bytes(
        a[0..8]
            .try_into()
            .expect("record header prefix is always 8 bytes"),
    )
    .expect("header");
    assert_eq!(header.record_len_bytes as usize, payload.len());
    assert_eq!(a[8..8 + payload.len()], payload[..]);
}
