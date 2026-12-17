use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, validate_node_id,
    validate_prealiased_normalization_profile_id, validate_prealiased_payload_lineage_id,
    validate_subject, DcqIdentity,
};

#[test]
fn validate_node_id_accepts_lowercase_pattern() {
    assert!(validate_node_id("node-1").is_ok());
}

#[test]
fn validate_node_id_rejects_windows_reserved() {
    let err = validate_node_id("con").expect_err("reserved device name must fail");
    assert!(err.to_string().contains("reserved device"));
}

#[test]
fn validate_subject_scenario_expected() {
    assert!(validate_subject("md.EXAMPLE.market").is_ok());
    assert!(validate_subject("mdbe.EXAMPLE.market").is_ok());
    assert!(validate_subject("mdlr.EXAMPLE.market").is_ok());
    assert!(validate_subject("nwf.profile_a.news").is_ok());
    assert!(validate_subject("md.example.market").is_err());
    assert!(validate_subject("md.EXAMPLE.MARKET").is_err());
}

#[test]
fn alias_generation_scenario_expected() {
    let mv = alias_payload_lineage_id(b"logical-map-version");
    let nv = alias_normalization_profile_id(b"logical-norm-version");
    assert!(mv.starts_with("mv2-"));
    assert!(nv.starts_with("nv2-"));
    assert_eq!(mv.len(), 36);
    assert_eq!(nv.len(), 36);
}

#[test]
fn validate_prealiased_versions_scenario_expected() {
    let mv = alias_payload_lineage_id(b"abc");
    let nv = alias_normalization_profile_id(b"def");
    assert!(validate_prealiased_payload_lineage_id(&mv).is_ok());
    assert!(validate_prealiased_normalization_profile_id(&nv).is_ok());
    assert!(validate_prealiased_payload_lineage_id("map-v1").is_err());
    assert!(validate_prealiased_normalization_profile_id("norm-v1").is_err());
}

#[test]
fn identity_accepts_path_safe_or_aliased_lineage_profile_expected() {
    let aliased = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("aliased identity");
    assert!(aliased.payload_lineage_id.starts_with("mv2-"));

    let path_safe = DcqIdentity::new("node-1", "md.EXAMPLE.market", "map-v1", "norm-v1")
        .expect("path-safe payload-lineage/profile identity");
    assert_eq!(path_safe.payload_lineage_id, "map-v1");
    assert_eq!(path_safe.normalization_profile_id, "norm-v1");
}
