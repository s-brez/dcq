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
fn latched_versions_must_match_runtime_identity_expected() {
    let latched_identity = identity(b"map-v1", b"norm-v1");
    let latched = latch_partition_profile(&latched_identity, SourceKind::RawCapture);

    validate_latched_partition_profile(&latched, &latched_identity, SourceKind::RawCapture)
        .expect("same identity/source_kind must pass");

    let changed = identity(b"map-v2", b"norm-v1");
    let err = validate_latched_partition_profile(&latched, &changed, SourceKind::RawCapture)
        .expect_err("changed versions must fail closed");
    assert!(err.to_string().contains("without partition roll"));
}

#[test]
fn partition_roll_required_when_versions_change_expected() {
    let id = identity(b"map-v1", b"norm-v1");
    let latched = latch_partition_profile(&id, SourceKind::RawCapture);

    assert!(!partition_roll_required_for_version_change(
        &latched,
        &id.payload_lineage_id,
        &id.normalization_profile_id
    ));

    let next_map = alias_payload_lineage_id(b"map-v2");
    assert!(partition_roll_required_for_version_change(
        &latched,
        &next_map,
        &id.normalization_profile_id
    ));
}

#[test]
fn source_kind_change_requires_roll_expected() {
    let id = identity(b"map-v1", b"norm-v1");
    let latched = latch_partition_profile(&id, SourceKind::RawCapture);

    let err = validate_latched_partition_profile(&latched, &id, SourceKind::UpstreamDbn)
        .expect_err("source_kind changes must fail closed");
    assert!(err.to_string().contains("source_kind changed"));
}

#[test]
fn unresolved_profile_fails_closed_expected() {
    validate_latched_profile_resolution(true).expect("resolved profile");
    let err = validate_latched_profile_resolution(false).expect_err("unresolved profile must fail");
    assert!(err.to_string().contains("could not resolve"));
}
