use dcq::{
    validate_publish_requires_replay_admission, validate_raw_terminal_progress,
    validate_replay_admission_append_order, DcqError, StreamAlignmentMode,
};

#[test]
fn alignment_order_enforced() {
    let err = validate_replay_admission_append_order(false, true)
        .expect_err("replay_admission before candidate commit must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));

    validate_replay_admission_append_order(true, true)
        .expect("candidate commit before replay_admission");
    validate_publish_requires_replay_admission(false, false).expect("no publish attempted");

    let err = validate_publish_requires_replay_admission(true, false)
        .expect_err("publish before committed admit must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let err = validate_raw_terminal_progress(StreamAlignmentMode::AlignmentRequired, false, false)
        .expect_err(
            "alignment-required stream needs REPLAY_ADMIT or REPLAY_EXCLUDE terminalization",
        );
    assert!(matches!(err, DcqError::HardStop(_)));

    validate_raw_terminal_progress(StreamAlignmentMode::AlignmentRequired, true, false)
        .expect("admit terminal");
    validate_raw_terminal_progress(StreamAlignmentMode::AlignmentRequired, false, true)
        .expect("exclude terminal");
}
