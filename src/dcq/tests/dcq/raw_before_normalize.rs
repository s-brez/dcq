use dcq::{
    validate_raw_before_normalize, validate_raw_excluded_from_replay_payload, DcqError, RecordKind,
};

#[test]
fn raw_commit_before_base() {
    let err = validate_raw_before_normalize(false, true)
        .expect_err("normalization before raw commit must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));

    validate_raw_before_normalize(true, true).expect("raw-before-normalize satisfied");
    validate_raw_excluded_from_replay_payload(RecordKind::NormalizedDbn)
        .expect("normalized replay payload");
    assert!(validate_raw_excluded_from_replay_payload(RecordKind::RawCapture).is_err());
}
