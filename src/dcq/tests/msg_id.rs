use dcq::{
    compute_payload_identity_hash, encode_msg_id_hex, validate_msg_id_hex, MsgIdContext, RecordKind,
};

#[test]
fn hex_encoding_fixed_len() {
    let raw = compute_payload_identity_hash(
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        b"payload",
    );
    let hex = encode_msg_id_hex(&raw);
    assert_eq!(hex.len(), 64);
    validate_msg_id_hex(&hex).expect("fixed-len lowercase hex");

    let ctx = MsgIdContext::new("md.EXAMPLE.market", "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let raw_capture =
        dcq::compute_publish_payload_identity_hash(RecordKind::RawCapture, &ctx, b"payload");
    assert_eq!(raw_capture, [0u8; 32]);
}
