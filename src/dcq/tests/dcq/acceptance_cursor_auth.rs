use dcq::{
    decode_acceptance_cursor_subject, encode_acceptance_cursor_subject,
    evaluate_acceptance_cursor_update_authorization, sign_acceptance_cursor_update,
    validate_acceptance_cursor_auth_config, validate_acceptance_cursor_subject_match,
    validate_acceptance_cursor_update, AcceptanceCursorAuthConfig, AcceptanceCursorAuthDecision,
    AcceptanceCursorIdentityTuple, AcceptanceCursorUpdate, AcceptanceCursorUpdateDecision,
    DcqError,
};

const ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const ACCEPTANCE_CURSOR_SIGNER_PUBLIC_KEY_ED25519: &str =
    "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=";

fn sample_auth_config() -> AcceptanceCursorAuthConfig {
    AcceptanceCursorAuthConfig {
        signer_public_key_ed25519: ACCEPTANCE_CURSOR_SIGNER_PUBLIC_KEY_ED25519.to_string(),
        tls_required: true,
        expected_account_pubkey: "acct-pub".to_string(),
        expected_issuer: "issuer-a".to_string(),
        acceptance_cursor_acl_enforced: true,
    }
}

fn sample_update() -> AcceptanceCursorUpdate {
    let mut update = AcceptanceCursorUpdate {
        node_id: "node-a".to_string(),
        subject: "md.EXAMPLE.market".to_string(),
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        aggregator_lane_assignment_epoch: 7,
        aggregator_lane_assignment_token_id: "aggregator-lane-assignment-token".to_string(),
        downstream_epoch: 2,
        accepted_replay_seq_next: 100,
        updated_ns: 1,
        signature_ed25519: String::new(),
    };
    sign_acceptance_cursor_update(&mut update, ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519)
        .expect("sign acceptance cursor");
    update
}

#[test]
fn reject_unauthorized_update() {
    let bad = AcceptanceCursorAuthConfig {
        signer_public_key_ed25519: ACCEPTANCE_CURSOR_SIGNER_PUBLIC_KEY_ED25519.to_string(),
        tls_required: false,
        expected_account_pubkey: "A".to_string(),
        expected_issuer: "I".to_string(),
        acceptance_cursor_acl_enforced: false,
    };
    let err =
        validate_acceptance_cursor_auth_config(&bad).expect_err("unauthorized config must fail");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn acl_attestation_required() {
    let bad = AcceptanceCursorAuthConfig {
        signer_public_key_ed25519: ACCEPTANCE_CURSOR_SIGNER_PUBLIC_KEY_ED25519.to_string(),
        tls_required: true,
        expected_account_pubkey: "A".to_string(),
        expected_issuer: "I".to_string(),
        acceptance_cursor_acl_enforced: false,
    };
    let err = validate_acceptance_cursor_auth_config(&bad).expect_err("acl attestation required");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn acceptance_cursor_monotonic_sequence_enforced() {
    let mut prev = sample_update();
    prev.subject = "md.EXAMPLE.trade".to_string();
    prev.payload_lineage_id = "mv2-aaaa".to_string();
    prev.normalization_profile_id = "nv2-bbbb".to_string();
    prev.signature_ed25519.clear();
    sign_acceptance_cursor_update(&mut prev, ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519)
        .expect("resign acceptance cursor");
    let candidate = AcceptanceCursorUpdate {
        accepted_replay_seq_next: 99,
        ..prev.clone()
    };
    let decision = validate_acceptance_cursor_update(Some(&prev), &candidate, 0, 200)
        .expect("same-epoch sequence regression must be ignored");
    assert_eq!(
        decision,
        AcceptanceCursorUpdateDecision::IgnoreInvalid {
            reason: "RECORD_SEQ_REGRESSION",
            emit_gap_ledger: true
        }
    );
}

#[test]
fn invalid_signature_runtime_update_ignored_with_gap_ledger() {
    let config = sample_auth_config();
    let mut update = sample_update();
    update.accepted_replay_seq_next = update.accepted_replay_seq_next.saturating_add(1);
    let encoded = encode_acceptance_cursor_subject(
        "node-a",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let decision = evaluate_acceptance_cursor_update_authorization(
        &config,
        &encoded,
        &update,
        AcceptanceCursorIdentityTuple {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
    )
    .expect("decision");
    assert_eq!(
        decision,
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "SIGNATURE_INVALID",
            emit_gap_ledger: true
        }
    );
}

#[test]
fn subject_tuple_mismatch_ignored_with_gap_ledger() {
    let config = sample_auth_config();
    let update = sample_update();
    let encoded = encode_acceptance_cursor_subject(
        "edge-z",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let decision = evaluate_acceptance_cursor_update_authorization(
        &config,
        &encoded,
        &update,
        AcceptanceCursorIdentityTuple {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
    )
    .expect("decision");
    assert_eq!(
        decision,
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "SUBJECT_TUPLE_MISMATCH",
            emit_gap_ledger: true
        }
    );
}

#[test]
fn subject_pattern_v1() {
    let encoded = encode_acceptance_cursor_subject(
        "node-a",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let decoded = decode_acceptance_cursor_subject(&encoded).expect("decode");
    assert_eq!(decoded.node_id, "node-a");
    assert_eq!(decoded.subject, "md.EXAMPLE.market");
    assert_eq!(
        decoded.payload_lineage_id,
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(
        decoded.normalization_profile_id,
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
    validate_acceptance_cursor_subject_match(
        &encoded,
        "node-a",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    .expect("match");
}

#[test]
fn subject_pattern_mismatch_rejected() {
    let encoded = encode_acceptance_cursor_subject(
        "node-a",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    assert!(validate_acceptance_cursor_subject_match(
        &encoded,
        "node-b",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    )
    .is_err());
    assert!(decode_acceptance_cursor_subject("dcq.ac.v1.node-a.bad*id.abc.def").is_err());
}
