use dcq::{
    append_acceptance_cursor_log_entry, compact_acceptance_cursor_log_startup,
    decode_incident_ledger_entry, derive_acceptance_cursor_signer_public_key_ed25519,
    encode_acceptance_cursor_subject, evaluate_acceptance_cursor_update_authorization_with_ledger,
    read_acceptance_cursor_log, read_ledger_entries, sign_acceptance_cursor_update,
    validate_acceptance_cursor_auth_config, validate_acceptance_cursor_update,
    AcceptanceCursorAuthConfig, AcceptanceCursorAuthDecision, AcceptanceCursorIdentityTuple,
    AcceptanceCursorLogLock, AcceptanceCursorUpdate, AcceptanceCursorUpdateDecision,
    IncidentLedgerReason, IncidentRecoveryState,
};

const ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const ACCEPTANCE_CURSOR_SIGNER_PUBLIC_KEY_ED25519: &str =
    "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=";

fn sample_update(seq: u64) -> AcceptanceCursorUpdate {
    let mut update = AcceptanceCursorUpdate {
        node_id: "node-1".to_string(),
        subject: "md.EXAMPLE.market".to_string(),
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        aggregator_lane_assignment_epoch: 7,
        aggregator_lane_assignment_token_id: "aggregator-lane-assignment-token".to_string(),
        downstream_epoch: 1,
        accepted_replay_seq_next: seq,
        updated_ns: 123,
        signature_ed25519: String::new(),
    };
    sign_acceptance_cursor_update(&mut update, ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519)
        .expect("sign acceptance cursor");
    update
}

fn sample_auth_config() -> AcceptanceCursorAuthConfig {
    AcceptanceCursorAuthConfig {
        signer_public_key_ed25519: ACCEPTANCE_CURSOR_SIGNER_PUBLIC_KEY_ED25519.to_string(),
        tls_required: true,
        expected_account_pubkey: "acc".to_string(),
        expected_issuer: "iss".to_string(),
        acceptance_cursor_acl_enforced: true,
    }
}

#[test]
fn acceptance_cursor_subject_encoding_contains_full_tuple_expected() {
    let subject = encode_acceptance_cursor_subject(
        "node-1",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    assert!(subject.starts_with("dcq.ac.v1.node-1."));
    let parts: Vec<&str> = subject.split('.').collect();
    assert_eq!(parts.len(), 7);
}

#[test]
fn acceptance_cursor_signer_public_key_derives_from_seed_expected() {
    let public_key =
        derive_acceptance_cursor_signer_public_key_ed25519(ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519)
            .expect("derive public key");
    assert_eq!(public_key, ACCEPTANCE_CURSOR_SIGNER_PUBLIC_KEY_ED25519);
}

#[test]
fn acceptance_cursor_update_monotonic_floor_extent_expected() {
    let previous = sample_update(10);
    let mut next = sample_update(11);
    assert_eq!(
        validate_acceptance_cursor_update(Some(&previous), &next, 0, 100).expect("valid"),
        AcceptanceCursorUpdateDecision::Advance
    );

    next.accepted_replay_seq_next = 9;
    assert_eq!(
        validate_acceptance_cursor_update(Some(&previous), &next, 0, 100)
            .expect("same-epoch regression is ignored"),
        AcceptanceCursorUpdateDecision::IgnoreInvalid {
            reason: "RECORD_SEQ_REGRESSION",
            emit_gap_ledger: true
        }
    );
    let below_floor = sample_update(5);
    assert!(validate_acceptance_cursor_update(None, &below_floor, 6, 100).is_err());
}

#[test]
fn acceptance_cursor_log_roundtrip_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("acceptance_cursor.log");
    append_acceptance_cursor_log_entry(&log_path, &sample_update(10)).expect("append1");
    append_acceptance_cursor_log_entry(&log_path, &sample_update(11)).expect("append2");
    let updates = read_acceptance_cursor_log(&log_path).expect("read");
    assert_eq!(updates.len(), 2);
    assert_eq!(updates[1].accepted_replay_seq_next, 11);
}

#[test]
fn acceptance_cursor_append_respects_node_log_lock_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("acceptance_cursor.log");
    let lock = AcceptanceCursorLogLock::acquire(tmp.path()).expect("acquire cursor log lock");
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (finished_tx, finished_rx) = std::sync::mpsc::channel();

    let append = std::thread::spawn(move || {
        started_tx.send(()).expect("signal append start");
        let result = append_acceptance_cursor_log_entry(&log_path, &sample_update(10));
        finished_tx.send(result).expect("signal append result");
    });

    started_rx.recv().expect("append thread started");
    assert!(matches!(
        finished_rx.recv_timeout(std::time::Duration::from_millis(250)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));

    drop(lock);
    finished_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("append should finish after lock release")
        .expect("append cursor entry");
    append.join().expect("join append thread");
}

#[test]
fn acceptance_cursor_startup_compaction_respects_node_log_lock_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("acceptance_cursor.log");
    append_acceptance_cursor_log_entry(&log_path, &sample_update(10)).expect("seed cursor log");
    let lock = AcceptanceCursorLogLock::acquire(tmp.path()).expect("acquire cursor log lock");
    let state_dir = tmp.path().to_path_buf();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (finished_tx, finished_rx) = std::sync::mpsc::channel();

    let compact = std::thread::spawn(move || {
        started_tx.send(()).expect("signal compaction start");
        let result = compact_acceptance_cursor_log_startup(&state_dir, false, true);
        finished_tx.send(result).expect("signal compaction result");
    });

    started_rx.recv().expect("compaction thread started");
    assert!(matches!(
        finished_rx.recv_timeout(std::time::Duration::from_millis(250)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));

    drop(lock);
    finished_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("compaction should finish after lock release")
        .expect("compact cursor log");
    compact.join().expect("join compaction thread");
}

#[test]
fn acceptance_cursor_auth_config_fail_closed_expected() {
    let valid = sample_auth_config();
    validate_acceptance_cursor_auth_config(&valid).expect("valid");

    let invalid = AcceptanceCursorAuthConfig {
        tls_required: false,
        ..valid
    };
    assert!(validate_acceptance_cursor_auth_config(&invalid).is_err());
}

#[test]
fn acceptance_cursor_auth_unauthorized_records_durable_ledger_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let config = sample_auth_config();
    let mut update = sample_update(42);
    update.aggregator_lane_assignment_token_id.clear();
    let subject = encode_acceptance_cursor_subject(
        &update.node_id,
        &update.subject,
        &update.payload_lineage_id,
        &update.normalization_profile_id,
    );
    let decision = evaluate_acceptance_cursor_update_authorization_with_ledger(
        &config,
        &subject,
        &update,
        AcceptanceCursorIdentityTuple {
            node_id: "node-1",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
        &ledger_path,
    )
    .expect("decision");
    assert_eq!(
        decision,
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "PAYLOAD_FENCE_INVALID",
            emit_gap_ledger: true
        }
    );
    let entries = read_ledger_entries(&ledger_path).expect("read ledger");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(
        record.reason,
        IncidentLedgerReason::DownstreamAcceptanceCursorAuthorizationRejected
    );
    assert_eq!(record.recovery_state, IncidentRecoveryState::Ignored);
    assert_eq!(
        record.response_class,
        dcq::incident::FailureResponseClass::EventOnlyRecover
    );
    assert_eq!(
        record.closed_authority,
        dcq::incident::ClosedAuthority::NoAuthority
    );
    assert!(record.affected_scope.contains("dcq_partition:node-1"));
    assert!(!record.invalid_segment);
    assert!(record.detail.contains("PAYLOAD_FENCE_INVALID"));
}

#[test]
fn acceptance_cursor_auth_authorized_does_not_emit_ledger_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let config = sample_auth_config();
    let update = sample_update(43);
    let subject = encode_acceptance_cursor_subject(
        &update.node_id,
        &update.subject,
        &update.payload_lineage_id,
        &update.normalization_profile_id,
    );
    let decision = evaluate_acceptance_cursor_update_authorization_with_ledger(
        &config,
        &subject,
        &update,
        AcceptanceCursorIdentityTuple {
            node_id: "node-1",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
        &ledger_path,
    )
    .expect("decision");
    assert_eq!(decision, AcceptanceCursorAuthDecision::Accept);
    let entries = read_ledger_entries(&ledger_path).expect("read ledger");
    assert!(entries.is_empty());
}
