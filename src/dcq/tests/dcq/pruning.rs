use dcq::{
    compute_recycle_decision, resolve_prune_eligibility_source, PruneEligibilitySource,
    RecycleDecision,
};

#[test]
fn dcq_enabled_pruning_requires_replay_index() {
    assert!(resolve_prune_eligibility_source(true, false).is_err());
    assert_eq!(
        resolve_prune_eligibility_source(true, true).expect("index"),
        PruneEligibilitySource::ReplayCandidateIndex
    );
}

#[test]
fn recycle_overflow_allocates_new_file() {
    let decision = compute_recycle_decision(7, u16::MAX, 8).expect("decision");
    assert_eq!(
        decision,
        RecycleDecision::AllocateNewFile { next_file_id: 8 }
    );
}
