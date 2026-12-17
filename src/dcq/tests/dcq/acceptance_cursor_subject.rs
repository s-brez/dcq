use dcq::{
    decode_acceptance_cursor_subject, encode_acceptance_cursor_subject,
    validate_acceptance_cursor_subject_match,
};

#[test]
fn subject_pattern_v1() {
    let encoded = encode_acceptance_cursor_subject(
        "node-a",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let decoded = decode_acceptance_cursor_subject(&encoded).expect("decode");
    assert_eq!(decoded.node_id, "node-a");
    assert_eq!(decoded.subject, "md.EXAMPLE.market");
    assert_eq!(
        decoded.payload_lineage_id,
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(
        decoded.normalization_profile_id,
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
    validate_acceptance_cursor_subject_match(
        &encoded,
        "node-a",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    .expect("match");
}
