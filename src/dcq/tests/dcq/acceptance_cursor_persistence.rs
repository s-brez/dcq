use dcq::{
    append_acceptance_cursor_log_entry, compact_acceptance_cursor_log_startup,
    read_acceptance_cursor_log, AcceptanceCursorCompactionOutcome, AcceptanceCursorLogLock,
    AcceptanceCursorUpdate, DcqError,
};

fn update(
    node_id: &str,
    subject: &str,
    payload_lineage_id: &str,
    normalization_profile_id: &str,
    epoch: u64,
    accepted_replay_seq_next: u64,
) -> AcceptanceCursorUpdate {
    AcceptanceCursorUpdate {
        node_id: node_id.to_string(),
        subject: subject.to_string(),
        payload_lineage_id: payload_lineage_id.to_string(),
        normalization_profile_id: normalization_profile_id.to_string(),
        aggregator_lane_assignment_epoch: 1,
        aggregator_lane_assignment_token_id: "aggregator-lane-assignment-token".to_string(),
        downstream_epoch: epoch,
        accepted_replay_seq_next,
        updated_ns: 1_700_000_000,
        signature_ed25519: String::new(),
    }
}

#[test]
fn reconstructible_state_enforced() {
    let temp = tempfile::tempdir().expect("tempdir");
    let state_dir = temp.path().join(".dcq_state");
    let log_path = state_dir.join("acceptance_cursor.log");

    append_acceptance_cursor_log_entry(
        &log_path,
        &update("node-a", "md.EXAMPLE.market", "mv2-a", "nv2-a", 1, 100),
    )
    .expect("append a1");
    append_acceptance_cursor_log_entry(
        &log_path,
        &update("node-b", "md.EXAMPLE.market", "mv2-b", "nv2-b", 1, 200),
    )
    .expect("append b1");
    append_acceptance_cursor_log_entry(
        &log_path,
        &update("node-a", "md.EXAMPLE.market", "mv2-a", "nv2-a", 1, 300),
    )
    .expect("append a2");

    let compacted =
        compact_acceptance_cursor_log_startup(&state_dir, false, true).expect("compact");
    assert_eq!(
        compacted,
        AcceptanceCursorCompactionOutcome::Compacted {
            retained_entries: 2,
            dropped_entries: 1
        }
    );

    let updates = read_acceptance_cursor_log(&log_path).expect("read");
    assert_eq!(updates.len(), 2);
    let latest_a = updates
        .iter()
        .find(|entry| entry.node_id == "node-a")
        .expect("node-a present");
    let latest_b = updates
        .iter()
        .find(|entry| entry.node_id == "node-b")
        .expect("node-b present");
    assert_eq!(latest_a.accepted_replay_seq_next, 300);
    assert_eq!(latest_b.accepted_replay_seq_next, 200);
}

#[test]
fn certified_compaction_policy_fail_closed() {
    let temp = tempfile::tempdir().expect("tempdir");
    let state_dir = temp.path().join(".dcq_state");
    let err = compact_acceptance_cursor_log_startup(&state_dir, true, true)
        .expect_err("certified compaction enable must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let skipped = compact_acceptance_cursor_log_startup(&state_dir, true, false)
        .expect("certified append-only skip");
    assert_eq!(
        skipped,
        AcceptanceCursorCompactionOutcome::SkippedCertifiedAppendOnly
    );
}

#[test]
fn acceptance_cursor_lock_exclusive() {
    let temp = tempfile::tempdir().expect("tempdir");
    let state_dir = temp.path().join(".dcq_state");
    let lock = AcceptanceCursorLogLock::acquire(&state_dir).expect("first lock");
    let err = AcceptanceCursorLogLock::acquire(&state_dir).expect_err("second lock must fail");
    assert!(matches!(err, DcqError::HardStop(_)));
    drop(lock);
    AcceptanceCursorLogLock::acquire(&state_dir).expect("lock released");
}
