use dcq::{
    derive_replay_start, evaluate_replay_backoff, replay_backoff_interval_ns,
    replay_budget_exhausted, AcceptanceCursorIdentityTuple, AcceptanceCursorUpdate,
};

fn expected_identity() -> AcceptanceCursorIdentityTuple<'static> {
    AcceptanceCursorIdentityTuple {
        node_id: "node-a",
        subject: "md.EXAMPLE.market",
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    }
}

fn acceptance_cursor(epoch: u64, accepted_replay_seq_next: u64) -> AcceptanceCursorUpdate {
    AcceptanceCursorUpdate {
        node_id: "node-a".to_string(),
        subject: "md.EXAMPLE.market".to_string(),
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        aggregator_lane_assignment_epoch: 1,
        aggregator_lane_assignment_token_id: "aggregator-lane-assignment-token".to_string(),
        downstream_epoch: epoch,
        accepted_replay_seq_next,
        updated_ns: 1_700_000_000,
        signature_ed25519: String::new(),
    }
}

#[test]
fn acceptance_cursor_replay_rules() {
    let valid = derive_replay_start(
        Some(&acceptance_cursor(7, 120)),
        expected_identity(),
        7,
        100,
        200,
    )
    .expect("valid acceptance cursor");
    assert_eq!(valid.replay_start_record_seq, 120);
    assert_eq!(valid.effective_downstream_epoch, 7);
    assert!(!valid.clear_resend_state);
    assert_eq!(valid.stale_reason, None);

    let missing =
        derive_replay_start(None, expected_identity(), 7, 100, 200).expect("missing fallback");
    assert_eq!(missing.replay_start_record_seq, 100);
    assert_eq!(missing.effective_downstream_epoch, 7);
    assert!(missing.clear_resend_state);
    assert_eq!(missing.stale_reason, Some("ACCEPTANCE_CURSOR_MISSING"));

    let stale = derive_replay_start(
        Some(&acceptance_cursor(6, 150)),
        expected_identity(),
        7,
        100,
        200,
    )
    .expect("stale fallback");
    assert_eq!(stale.replay_start_record_seq, 100);
    assert_eq!(stale.effective_downstream_epoch, 7);
    assert!(stale.clear_resend_state);
    assert_eq!(stale.stale_reason, Some("EPOCH_REGRESSION"));
}

#[test]
fn bounded_replay_backoff() {
    let hash_a = [0x11u8; 16];
    let hash_b = [0x22u8; 16];

    let i0 = replay_backoff_interval_ns(1, 32, 0, &hash_a).expect("i0");
    let i1 = replay_backoff_interval_ns(1, 32, 1, &hash_a).expect("i1");
    let i5 = replay_backoff_interval_ns(1, 32, 5, &hash_a).expect("i5");
    assert!(i0 >= 1_000_000_000);
    assert!(i1 >= i0);
    assert!(i5 <= 32_000_000_000);

    let same_hash_again = replay_backoff_interval_ns(1, 32, 3, &hash_a).expect("same hash");
    let same_hash_again_2 = replay_backoff_interval_ns(1, 32, 3, &hash_a).expect("same hash");
    assert_eq!(same_hash_again, same_hash_again_2);

    let different_hash = replay_backoff_interval_ns(1, 32, 3, &hash_b).expect("different hash");
    assert_ne!(same_hash_again, different_hash);

    let not_due =
        evaluate_replay_backoff(1, 8, 2, &hash_a, 1_000_000_000, 1_500_000_000).expect("due");
    assert!(!not_due.attempt_allowed);
    assert!(not_due.wait_remaining_ns > 0);

    let due =
        evaluate_replay_backoff(1, 8, 2, &hash_a, 1_000_000_000, 20_000_000_000).expect("due");
    assert!(due.attempt_allowed);
    assert_eq!(due.wait_remaining_ns, 0);

    let records_only = replay_budget_exhausted(100, 0, 100, 1_000).expect("records");
    assert!(records_only);
    let bytes_only = replay_budget_exhausted(100, 1024, 1, 1024).expect("bytes");
    assert!(bytes_only);
}
