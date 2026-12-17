use dcq::{
    compute_payload_identity_hash, compute_publish_payload_identity_hash, encode_msg_id_hex,
    encode_record_seq_header, validate_msg_id_hex, MsgIdContext, RecordKind,
};

#[test]
fn msg_id_deterministic_expected() {
    let ctx = MsgIdContext::new("md.EXAMPLE.market", "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let raw1 = ctx.compute_raw(b"payload");
    let raw2 = compute_payload_identity_hash(
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        b"payload",
    );
    assert_eq!(raw1, raw2);
    let hex = encode_msg_id_hex(&raw1);
    validate_msg_id_hex(&hex).expect("valid");
}

#[test]
fn payload_identity_hash_and_quar_raw_zero_expected() {
    let ctx = MsgIdContext::new("md.EXAMPLE.market", "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(
        compute_publish_payload_identity_hash(RecordKind::RawCapture, &ctx, b"payload"),
        [0u8; 32]
    );
    assert_eq!(
        compute_publish_payload_identity_hash(RecordKind::QuarRaw, &ctx, b"payload"),
        [0u8; 32]
    );
    assert_ne!(
        compute_publish_payload_identity_hash(RecordKind::NormalizedDbn, &ctx, b"payload"),
        [0u8; 32]
    );
}

#[test]
fn record_seq_header_encoding_expected() {
    assert_eq!(encode_record_seq_header(0), "0");
    assert_eq!(encode_record_seq_header(12345), "12345");
    assert_eq!(encode_record_seq_header(u64::MAX), "18446744073709551615");
}

#[test]
fn msg_id_hex_header_encoding_expected() {
    let raw = [0xab_u8; 32];
    let hex = encode_msg_id_hex(&raw);
    assert_eq!(hex.len(), 64);
    assert_eq!(hex, "ab".repeat(32).as_str());
}
