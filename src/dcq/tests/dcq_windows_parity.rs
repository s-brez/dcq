use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, pin_commit_marker_pages,
    prepare_new_segment, resolve_cert_claim_scope, CertClaimScope, DcqIdentity, DcqKind,
};

fn identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

#[cfg(windows)]
#[test]
fn windows_cert_claim_scope_correctness_only_enforced() {
    let scope = resolve_cert_claim_scope(true, Some("performance")).expect("scope");
    assert_eq!(scope, CertClaimScope::CorrectnessOnly);
}

#[cfg(not(windows))]
#[test]
fn non_windows_scope_defaults_to_performance_expected() {
    let scope = resolve_cert_claim_scope(false, None).expect("scope");
    assert_eq!(scope, CertClaimScope::Performance);
}

#[test]
fn certified_marker_pinning_platform_gate_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    #[cfg(any(unix, windows))]
    let _pin =
        pin_commit_marker_pages(true, &prepared.path).expect("certified marker pinning gate");
    #[cfg(not(any(unix, windows)))]
    assert!(pin_commit_marker_pages(true, &prepared.path).is_err());
}
