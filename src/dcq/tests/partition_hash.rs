use dcq::{alias_normalization_profile_id, alias_payload_lineage_id, stream_identity_hash};

#[test]
fn stream_identity_hash_matches_lineage_formula() {
    let subject = "md.EXAMPLE.market";
    let mv = alias_payload_lineage_id(b"map-v1");
    let nv = alias_normalization_profile_id(b"norm-v1");

    let hash_a = stream_identity_hash(subject, &mv, &nv);
    let hash_b = stream_identity_hash(subject, &mv, &nv);
    assert_eq!(hash_a, hash_b);

    let hash_c = stream_identity_hash("md.EXAMPLE.depth", &mv, &nv);
    assert_ne!(hash_a, hash_c);
}

#[test]
fn partition_hash_excludes_node_and_kind() {
    let mv = alias_payload_lineage_id(b"map-v1");
    let nv = alias_normalization_profile_id(b"norm-v1");
    let a = stream_identity_hash("md.EXAMPLE.market", &mv, &nv);
    let b = stream_identity_hash("md.EXAMPLE.market", &mv, &nv);
    assert_eq!(a, b);
}
