use dcq::{
    evaluate_tier_prune_eligibility, DcqError, DcqKind, TierPruneEligibilityDecision,
    TierPruneEligibilityInput,
};

#[test]
fn tier_specific_enforced() {
    let raw = evaluate_tier_prune_eligibility(TierPruneEligibilityInput {
        dcq_kind: DcqKind::Raw,
        segment_terminal_seq: 99,
        raw_disposition_seq_next: Some(100),
        downstream_record_seq: None,
        replay_index_updated: false,
        quarantine_prune_attempted: false,
    })
    .expect("raw eligibility");
    assert_eq!(raw, TierPruneEligibilityDecision { eligible: true });

    let base = evaluate_tier_prune_eligibility(TierPruneEligibilityInput {
        dcq_kind: DcqKind::Candidate,
        segment_terminal_seq: 200,
        raw_disposition_seq_next: None,
        downstream_record_seq: Some(220),
        replay_index_updated: true,
        quarantine_prune_attempted: false,
    })
    .expect("candidate eligibility");
    assert_eq!(base, TierPruneEligibilityDecision { eligible: true });

    let base_missing_index = evaluate_tier_prune_eligibility(TierPruneEligibilityInput {
        dcq_kind: DcqKind::Candidate,
        segment_terminal_seq: 200,
        raw_disposition_seq_next: None,
        downstream_record_seq: Some(220),
        replay_index_updated: false,
        quarantine_prune_attempted: false,
    })
    .expect_err("candidate pruning requires replay index");
    assert!(matches!(base_missing_index, DcqError::FailClosed(_)));

    let quarantine = evaluate_tier_prune_eligibility(TierPruneEligibilityInput {
        dcq_kind: DcqKind::Quarantine,
        segment_terminal_seq: 10,
        raw_disposition_seq_next: None,
        downstream_record_seq: None,
        replay_index_updated: false,
        quarantine_prune_attempted: true,
    })
    .expect_err("quarantine pruning disabled in v1");
    assert!(matches!(quarantine, DcqError::FailClosed(_)));
}
