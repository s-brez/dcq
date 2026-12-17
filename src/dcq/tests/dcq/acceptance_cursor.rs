use dcq::{
    validate_acceptance_cursor_update, AcceptanceCursorUpdate, AcceptanceCursorUpdateDecision,
};

fn update(epoch: u64, seq: u64) -> AcceptanceCursorUpdate {
    AcceptanceCursorUpdate {
        node_id: "node-a".to_string(),
        subject: "md.EXAMPLE.market".to_string(),
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        aggregator_lane_assignment_epoch: 1,
        aggregator_lane_assignment_token_id: "aggregator-lane-assignment-token".to_string(),
        downstream_epoch: epoch,
        accepted_replay_seq_next: seq,
        updated_ns: 1_700_000_000,
        signature_ed25519: String::new(),
    }
}

#[test]
fn epoch_adoption_enforced() {
    let previous = update(10, 200);
    let candidate = update(11, 150);
    let decision = validate_acceptance_cursor_update(Some(&previous), &candidate, 100, 500)
        .expect("higher epoch adoption must be allowed");
    assert_eq!(decision, AcceptanceCursorUpdateDecision::Advance);
}

#[test]
fn stale_rules_enforced() {
    let previous = update(10, 200);
    let stale_epoch = update(9, 220);
    let stale_decision = validate_acceptance_cursor_update(Some(&previous), &stale_epoch, 100, 500)
        .expect("stale epoch ignored");
    assert_eq!(
        stale_decision,
        AcceptanceCursorUpdateDecision::IgnoreStale {
            reason: "EPOCH_REGRESSION",
            emit_gap_ledger: true,
        }
    );

    let mut mismatch_identity = update(10, 220);
    mismatch_identity.subject = "md.EXAMPLE.futures".to_string();
    let mismatch_decision =
        validate_acceptance_cursor_update(Some(&previous), &mismatch_identity, 100, 500)
            .expect("identity mismatch ignored");
    assert_eq!(
        mismatch_decision,
        AcceptanceCursorUpdateDecision::IgnoreStale {
            reason: "IDENTITY_MISMATCH",
            emit_gap_ledger: true,
        }
    );
}

#[test]
fn monotonic_sequence_enforced() {
    let previous = update(10, 200);
    let candidate = update(10, 199);
    let decision = validate_acceptance_cursor_update(Some(&previous), &candidate, 100, 500)
        .expect("stale sequence");
    assert_eq!(
        decision,
        AcceptanceCursorUpdateDecision::IgnoreInvalid {
            reason: "RECORD_SEQ_REGRESSION",
            emit_gap_ledger: true,
        }
    );
}

#[test]
fn floor_and_extent_hard_stop() {
    let below_floor = update(1, 99);
    assert!(validate_acceptance_cursor_update(None, &below_floor, 100, 500).is_err());

    let beyond_extent = update(1, 501);
    assert!(validate_acceptance_cursor_update(None, &beyond_extent, 100, 500).is_err());
}
