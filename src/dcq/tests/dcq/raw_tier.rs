use dcq::{
    validate_raw_tier_append_record, validate_raw_tier_committed_only_visibility,
    validate_raw_tier_recovery_only, DcqError, RecordKind,
};

#[test]
fn raw_only_and_recovery_only() {
    validate_raw_tier_append_record(RecordKind::RawCapture, &[0u8; 32]).expect("raw ingress");
    validate_raw_tier_committed_only_visibility(true).expect("committed-only");
    validate_raw_tier_recovery_only(false).expect("recovery-only");

    let kind_err = validate_raw_tier_append_record(RecordKind::NormalizedDbn, &[0u8; 32])
        .expect_err("only RAW_CAPTURE allowed");
    assert!(matches!(kind_err, DcqError::HardStop(_)));

    let msgid_err = validate_raw_tier_append_record(RecordKind::RawCapture, &[1u8; 32])
        .expect_err("raw payload_identity_hash must be all-zero");
    assert!(matches!(msgid_err, DcqError::HardStop(_)));

    let visibility_err = validate_raw_tier_committed_only_visibility(false)
        .expect_err("raw tier committed-only visibility required");
    assert!(matches!(visibility_err, DcqError::FailClosed(_)));

    let replay_err =
        validate_raw_tier_recovery_only(true).expect_err("raw tier replay source forbidden");
    assert!(matches!(replay_err, DcqError::HardStop(_)));
}
