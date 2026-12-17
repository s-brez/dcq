use dcq::{validate_writeback_invariants, DcqError, DATA_START, SEGMENT_HEADER_BYTES};

#[test]
fn writeback_invariants_enforced() {
    validate_writeback_invariants(
        DATA_START as u64,
        DATA_START as u64,
        SEGMENT_HEADER_BYTES as u64,
    )
    .expect("writeback invariants");

    let lag = validate_writeback_invariants(
        DATA_START as u64 + 64,
        DATA_START as u64,
        SEGMENT_HEADER_BYTES as u64,
    )
    .expect_err("writeback completion must cover durability target");
    assert!(matches!(lag, DcqError::HardStop(_)));

    let missing_marker_pages = validate_writeback_invariants(
        DATA_START as u64,
        DATA_START as u64,
        SEGMENT_HEADER_BYTES as u64 + 1,
    )
    .expect_err("writeback hints must include CommitMarker pages");
    assert!(matches!(missing_marker_pages, DcqError::FailClosed(_)));
}
