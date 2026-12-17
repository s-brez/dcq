use dcq::{validate_quarantine_capacity, DcqError, QuarantineCapacity};

#[test]
fn quarantine_exhaustion_hard_stop() {
    validate_quarantine_capacity(QuarantineCapacity {
        pending_records: 10,
        pending_bytes: 512,
        max_pending_records: 10,
        max_pending_bytes: 1_024,
    })
    .expect("within bounds");

    let records_err = validate_quarantine_capacity(QuarantineCapacity {
        pending_records: 11,
        pending_bytes: 512,
        max_pending_records: 10,
        max_pending_bytes: 1_024,
    })
    .expect_err("records bound must hard-stop");
    assert!(matches!(records_err, DcqError::HardStop(_)));

    let bytes_err = validate_quarantine_capacity(QuarantineCapacity {
        pending_records: 10,
        pending_bytes: 1_025,
        max_pending_records: 10,
        max_pending_bytes: 1_024,
    })
    .expect_err("bytes bound must hard-stop");
    assert!(matches!(bytes_err, DcqError::HardStop(_)));
}
