use dcq::{
    stop_cause_invalidates_segment, validate_stop_cause_invalidation, DcqError, InvalidationCause,
};

#[test]
fn capacity_stop_no_invalidate() {
    assert!(!stop_cause_invalidates_segment(
        InvalidationCause::CapacityExceeded
    ));
    assert!(stop_cause_invalidates_segment(
        InvalidationCause::UpstreamGap
    ));
    assert!(stop_cause_invalidates_segment(
        InvalidationCause::ChecksumCorruption
    ));

    validate_stop_cause_invalidation(InvalidationCause::CapacityExceeded, false)
        .expect("capacity stop without invalidation");
    let err = validate_stop_cause_invalidation(InvalidationCause::CapacityExceeded, true)
        .expect_err("capacity stop must not invalidate");
    assert!(matches!(err, DcqError::FailClosed(_)));

    validate_stop_cause_invalidation(InvalidationCause::UpstreamGap, true)
        .expect("upstream gap may invalidate");
}
