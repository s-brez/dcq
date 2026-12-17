use dcq::{validate_replay_admission_append_order, DcqError};

#[test]
fn alignment_after_base_commit() {
    let err = validate_replay_admission_append_order(false, true)
        .expect_err("alignment/replay_admission before candidate commit must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));

    validate_replay_admission_append_order(true, true)
        .expect("replay_admission after candidate commit");
}
