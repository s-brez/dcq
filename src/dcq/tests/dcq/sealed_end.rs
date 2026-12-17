use dcq::{resolve_external_side_effect_boundary, DcqError, DATA_START};

#[test]
fn sealed_end_not_used_expected() {
    let committed = DATA_START as u64 + 4_096;
    let visible = committed + 8_192;
    let publish_end =
        resolve_external_side_effect_boundary(committed, visible).expect("side-effect boundary");
    assert_eq!(publish_end, committed);
}

#[test]
fn sealed_end_below_committed_hard_stop_expected() {
    let committed = DATA_START as u64 + 4_096;
    let err = resolve_external_side_effect_boundary(committed, committed - 1)
        .expect_err("regression must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}
