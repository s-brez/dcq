use dcq::{
    validate_publish_requires_replay_admission, validate_raw_terminal_progress,
    validate_replay_admission_append_order, DcqError, StreamAlignmentMode,
};

#[test]
fn non_alignment_rules() {
    validate_replay_admission_append_order(true, true)
        .expect("candidate commit before replay_admission");
    validate_publish_requires_replay_admission(true, true).expect("publish after admit");
    validate_raw_terminal_progress(StreamAlignmentMode::NonAlignment, true, false)
        .expect("non-alignment terminal via admit");

    let err = validate_publish_requires_replay_admission(true, false)
        .expect_err("publish before admit forbidden");
    assert!(matches!(err, DcqError::HardStop(_)));

    let err = validate_raw_terminal_progress(StreamAlignmentMode::NonAlignment, false, false)
        .expect_err("non-alignment requires admit terminalization");
    assert!(matches!(err, DcqError::HardStop(_)));

    let err = validate_raw_terminal_progress(StreamAlignmentMode::NonAlignment, true, true)
        .expect_err("non-alignment REPLAY_EXCLUDE terminalization forbidden");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
