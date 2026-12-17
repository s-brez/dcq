use dcq::{validate_publish_requires_replay_admission, DcqError};

#[test]
fn replay_admission_required_for_publish() {
    let err = validate_publish_requires_replay_admission(true, false)
        .expect_err("publish before committed admit must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    validate_publish_requires_replay_admission(true, true).expect("publish allowed after admit");
    validate_publish_requires_replay_admission(false, false).expect("no publish attempt");
}
