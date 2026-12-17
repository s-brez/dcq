use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, latch_partition_profile,
    partition_roll_required_for_version_change, validate_latched_partition_profile,
    validate_latched_profile_resolution, DcqIdentity, SourceKind,
};

fn identity(map: &[u8], norm: &[u8]) -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(map),
        alias_normalization_profile_id(norm),
    )
    .expect("identity")
}

#[test]
fn latched_versions_enforced() {
    let base = identity(b"map-v1", b"norm-v1");
    let latched = latch_partition_profile(&base, SourceKind::RawCapture);

    validate_latched_partition_profile(&latched, &base, SourceKind::RawCapture)
        .expect("same profile must pass");

    let next = identity(b"map-v2", b"norm-v1");
    assert!(partition_roll_required_for_version_change(
        &latched,
        &next.payload_lineage_id,
        &next.normalization_profile_id
    ));

    let err = validate_latched_partition_profile(&latched, &next, SourceKind::RawCapture)
        .expect_err("version change without roll must fail closed");
    assert!(err.to_string().contains("without partition roll"));

    let err = validate_latched_partition_profile(&latched, &base, SourceKind::UpstreamDbn)
        .expect_err("source_kind changes require roll");
    assert!(err.to_string().contains("source_kind changed"));

    validate_latched_profile_resolution(true).expect("resolved profile");
    let unresolved =
        validate_latched_profile_resolution(false).expect_err("unresolved profile must fail");
    assert!(unresolved.to_string().contains("could not resolve"));
}
