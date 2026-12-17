use dcq::{validate_tier_record_kind, DcqError, DcqKind, RecordKind};

#[test]
fn replay_base_only() {
    validate_tier_record_kind(DcqKind::Candidate, RecordKind::NormalizedDbn)
        .expect("candidate data");
    validate_tier_record_kind(DcqKind::Candidate, RecordKind::ReplayAdmitRange)
        .expect("replay_admission");
    validate_tier_record_kind(DcqKind::Candidate, RecordKind::ReplayExcludeRange).expect("exclude");

    let err = validate_tier_record_kind(DcqKind::Candidate, RecordKind::RawCapture)
        .expect_err("raw tier records must not replay from replay-admitted view");
    assert!(matches!(err, DcqError::HardStop(_)));
}
