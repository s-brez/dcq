use dcq::{validate_safe_simplifications, DcqError};

#[test]
fn commit_groups_and_quar_diag() {
    validate_safe_simplifications(false, false, false).expect("safe simplifications");

    let err = validate_safe_simplifications(true, false, false)
        .expect_err("payload_identity_hash persistence forbidden");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let err =
        validate_safe_simplifications(false, true, false).expect_err("per-record CRC forbidden");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let err = validate_safe_simplifications(false, false, true)
        .expect_err("quarantine source_group_id required");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
