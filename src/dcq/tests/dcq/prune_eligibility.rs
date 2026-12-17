use dcq::{resolve_prune_eligibility_source, DcqError, PruneEligibilitySource};

#[test]
fn requires_durable_evidence() {
    let err = resolve_prune_eligibility_source(true, false)
        .expect_err("dcq-enabled prune eligibility requires durable replay index");
    assert!(matches!(err, DcqError::FailClosed(_)));

    assert_eq!(
        resolve_prune_eligibility_source(true, true).expect("dcq-enabled index"),
        PruneEligibilitySource::ReplayCandidateIndex
    );
    assert_eq!(
        resolve_prune_eligibility_source(false, false).expect("best-effort scan"),
        PruneEligibilitySource::ScanOnlyBestEffort
    );
}
