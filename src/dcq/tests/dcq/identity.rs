use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, partition_key_from_partition_dir,
    validate_prealiased_normalization_profile_id, validate_prealiased_payload_lineage_id,
    DcqIdentity,
};

#[test]
fn alias_rules_authoritative() {
    let map = alias_payload_lineage_id(b"logical-map-version");
    let norm = alias_normalization_profile_id(b"logical-norm-version");

    validate_prealiased_payload_lineage_id(&map).expect("pre-aliased map");
    validate_prealiased_normalization_profile_id(&norm).expect("pre-aliased norm");
    assert!(validate_prealiased_payload_lineage_id("map-v1").is_err());
    assert!(validate_prealiased_normalization_profile_id("norm-v1").is_err());

    let identity = DcqIdentity::new("node-1", "md.EXAMPLE.market", map.clone(), norm.clone())
        .expect("identity");

    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp
        .path()
        .join(&identity.node_id)
        .join("candidate")
        .join(&identity.subject)
        .join(&identity.payload_lineage_id)
        .join(&identity.normalization_profile_id);
    std::fs::create_dir_all(&partition_dir).expect("mkdir");

    let parsed = partition_key_from_partition_dir(&partition_dir).expect("partition key");
    assert_eq!(parsed.identity.payload_lineage_id, map);
    assert_eq!(parsed.identity.normalization_profile_id, norm);
}
