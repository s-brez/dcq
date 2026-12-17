use super::*;

#[test]
fn writeback_completed_end_monotonic_per_generation_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        11,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    record_writeback_completed_end(&prepared.path, 32_768).expect("first completed-end cursor");
    let err = record_writeback_completed_end(&prepared.path, 16_384)
        .expect_err("cursor regression must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}
