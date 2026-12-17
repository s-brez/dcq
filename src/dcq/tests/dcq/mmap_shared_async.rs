use dcq::{resolve_mmap_shared_async_committed_boundary, DcqError, DATA_START};

#[test]
fn committed_boundary_from_marker_expected() {
    let committed = DATA_START as u64 + 16_384;
    let resolved = resolve_mmap_shared_async_committed_boundary(committed, committed, None)
        .expect("boundary resolution");
    assert_eq!(resolved.durable_committed_end_bytes, committed);
    assert_eq!(resolved.committed_end_bytes, committed);
}

#[test]
fn committed_boundary_scan_regression_hard_stop_expected() {
    let committed = DATA_START as u64 + 16_384;
    let err = resolve_mmap_shared_async_committed_boundary(committed, committed - 1, None)
        .expect_err("scan regression must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}
