use super::*;

#[test]
fn acceptance_cursor_auth_runtime_gate_emits_incident_ledger_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let auth_config = sample_auth_config();
    let mut update = sample_update();
    update.accepted_replay_seq_next = update.accepted_replay_seq_next.saturating_add(1);
    update.signature_ed25519.clear();
    let decision = run_sample_runtime_acceptance_cursor_gate(
        &auth_config,
        &update,
        &ledger_path,
        None,
        None,
        None,
        None,
    )
    .expect("auth decision");

    assert_eq!(
        decision.auth_decision,
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "SIGNATURE_INVALID",
            emit_gap_ledger: true
        }
    );
    let entries = read_ledger_entries(&ledger_path).expect("ledger read");
    assert_eq!(entries.len(), 1);
}

#[test]
fn acceptance_cursor_runtime_gate_persists_accepted_update_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let acceptance_cursor_log_path = tmp.path().join("acceptance_cursor.log");
    let auth_config = sample_auth_config();
    let mut previous = sample_update();
    previous.accepted_replay_seq_next = previous.accepted_replay_seq_next.saturating_sub(1);
    sign_acceptance_cursor_update(&mut previous, ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519)
        .expect("resign acceptance cursor");
    let update = sample_update();
    let decision = run_sample_runtime_acceptance_cursor_gate(
        &auth_config,
        &update,
        &ledger_path,
        Some(&acceptance_cursor_log_path),
        Some(&previous),
        Some(sample_contiguous_prefix_proof(&update)),
        Some(accepted_owner_fence()),
    )
    .expect("runtime acceptance cursor gate");

    assert_eq!(decision.auth_decision, AcceptanceCursorAuthDecision::Accept);
    let persisted =
        read_acceptance_cursor_log(&acceptance_cursor_log_path).expect("acceptance cursor log");
    assert_eq!(persisted, vec![update]);
    let ledger = read_ledger_entries(&ledger_path).expect("ledger");
    assert!(ledger.is_empty());
}

#[test]
fn acceptance_cursor_runtime_gate_rejects_missing_owner_fence_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let auth_config = sample_auth_config();
    let previous = sample_update();
    let update = sample_update();
    let decision = run_sample_runtime_acceptance_cursor_gate(
        &auth_config,
        &update,
        &ledger_path,
        None,
        Some(&previous),
        Some(sample_contiguous_prefix_proof(&update)),
        None,
    )
    .expect("runtime acceptance cursor gate");

    assert_eq!(
        decision.auth_decision,
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "OWNER_FENCE_MISSING",
            emit_gap_ledger: true
        }
    );
    assert!(decision.update_decision.is_none());
    assert!(decision.replay_start.is_none());
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
}

#[test]
fn acceptance_cursor_runtime_gate_rejects_unproven_contiguous_prefix_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let auth_config = sample_auth_config();
    let previous = sample_update();
    let mut update = sample_update();
    update.accepted_replay_seq_next = update.accepted_replay_seq_next.saturating_add(5);
    sign_acceptance_cursor_update(&mut update, ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519)
        .expect("resign acceptance cursor");
    let decision = run_sample_runtime_acceptance_cursor_gate(
        &auth_config,
        &update,
        &ledger_path,
        None,
        Some(&previous),
        Some(RuntimeContiguousPrefixProofInput {
            contiguous_accepted_replay_seq_next: update.accepted_replay_seq_next.saturating_sub(1),
            ..sample_contiguous_prefix_proof(&update)
        }),
        Some(accepted_owner_fence()),
    )
    .expect("runtime acceptance cursor gate");

    assert_eq!(
        decision.auth_decision,
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "CONTIG_PREFIX_RECORD_SEQ_NOT_PROVEN",
            emit_gap_ledger: true
        }
    );
    assert!(decision.update_decision.is_none());
    assert!(decision.replay_start.is_none());
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
}

#[test]
fn acceptance_cursor_runtime_gate_rejects_contiguous_prefix_lineage_mismatch_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let auth_config = sample_auth_config();
    let mut previous = sample_update();
    previous.accepted_replay_seq_next = previous.accepted_replay_seq_next.saturating_sub(1);
    sign_acceptance_cursor_update(&mut previous, ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519)
        .expect("resign acceptance cursor");
    let update = sample_update();
    let decision = run_sample_runtime_acceptance_cursor_gate(
        &auth_config,
        &update,
        &ledger_path,
        None,
        Some(&previous),
        Some(RuntimeContiguousPrefixProofInput {
            payload_lineage_id: "mv2-cccccccccccccccccccccccccccccccc",
            ..sample_contiguous_prefix_proof(&update)
        }),
        Some(accepted_owner_fence()),
    )
    .expect("runtime acceptance cursor gate");

    assert_eq!(
        decision.auth_decision,
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "CONTIG_PREFIX_PAYLOAD_LINEAGE_ID_MISMATCH",
            emit_gap_ledger: true
        }
    );
    assert!(decision.update_decision.is_none());
    assert!(decision.replay_start.is_none());
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
}

#[test]
fn acceptance_cursor_runtime_gate_rejects_contiguous_prefix_epoch_mismatch_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let auth_config = sample_auth_config();
    let mut previous = sample_update();
    previous.accepted_replay_seq_next = previous.accepted_replay_seq_next.saturating_sub(1);
    sign_acceptance_cursor_update(&mut previous, ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519)
        .expect("resign acceptance cursor");
    let update = sample_update();
    let decision = run_sample_runtime_acceptance_cursor_gate(
        &auth_config,
        &update,
        &ledger_path,
        None,
        Some(&previous),
        Some(RuntimeContiguousPrefixProofInput {
            downstream_epoch: update.downstream_epoch.saturating_add(1),
            ..sample_contiguous_prefix_proof(&update)
        }),
        Some(accepted_owner_fence()),
    )
    .expect("runtime acceptance cursor gate");

    assert_eq!(
        decision.auth_decision,
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "CONTIG_PREFIX_EPOCH_MISMATCH",
            emit_gap_ledger: true
        }
    );
    assert!(decision.update_decision.is_none());
    assert!(decision.replay_start.is_none());
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
}

#[test]
fn acceptance_cursor_runtime_gate_rejects_stale_owner_failover_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let auth_config = sample_auth_config();
    let update = sample_update();
    let decision = run_sample_runtime_acceptance_cursor_gate(
        &auth_config,
        &update,
        &ledger_path,
        None,
        None,
        None,
        Some(RuntimeOwnershipFenceInput {
            active_owner_id: "owner-b",
            active_owner_epoch: 9,
            candidate_owner_id: "owner-a",
            candidate_owner_epoch: 8,
        }),
    )
    .expect("runtime acceptance cursor gate");

    assert_eq!(
        decision.auth_decision,
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "STALE_OWNER_FENCE",
            emit_gap_ledger: true
        }
    );
    assert!(decision.update_decision.is_none());
    assert!(decision.replay_start.is_none());
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
}

#[test]
fn replay_control_runtime_gate_rejects_stale_owner_update_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let decision = run_runtime_replay_control_gate(RuntimeReplayControlInput {
        ledger_path: &ledger_path,
        lineage: sample_lineage(),
        active_replay_control_epoch: 9,
        candidate_replay_control_epoch: 9,
        ownership_fence: Some(RuntimeOwnershipFenceInput {
            active_owner_id: "owner-b",
            active_owner_epoch: 9,
            candidate_owner_id: "owner-a",
            candidate_owner_epoch: 9,
        }),
    })
    .expect("runtime replay-control gate");

    assert!(!decision.accepted);
    assert_eq!(decision.effective_replay_control_epoch, 9);
    assert_eq!(decision.reject_reason, Some("STALE_OWNER_FENCE"));
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
}

#[test]
fn replay_control_runtime_gate_rejects_missing_owner_fence_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let decision = run_runtime_replay_control_gate(RuntimeReplayControlInput {
        ledger_path: &ledger_path,
        lineage: sample_lineage(),
        active_replay_control_epoch: 7,
        candidate_replay_control_epoch: 8,
        ownership_fence: None,
    })
    .expect("runtime replay-control gate");

    assert!(!decision.accepted);
    assert_eq!(decision.effective_replay_control_epoch, 7);
    assert_eq!(decision.reject_reason, Some("OWNER_FENCE_MISSING"));
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert_eq!(entries.len(), 1);
}

#[test]
fn replay_control_runtime_gate_accepts_monotonic_owner_fence_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    let decision = run_runtime_replay_control_gate(RuntimeReplayControlInput {
        ledger_path: &ledger_path,
        lineage: sample_lineage(),
        active_replay_control_epoch: 7,
        candidate_replay_control_epoch: 8,
        ownership_fence: Some(RuntimeOwnershipFenceInput {
            active_owner_id: "owner-a",
            active_owner_epoch: 9,
            candidate_owner_id: "owner-a",
            candidate_owner_epoch: 9,
        }),
    })
    .expect("runtime replay-control gate");

    assert!(decision.accepted);
    assert_eq!(decision.effective_replay_control_epoch, 8);
    assert_eq!(decision.reject_reason, None);
    let entries = read_ledger_entries(&ledger_path).expect("ledger");
    assert!(entries.is_empty());
}
