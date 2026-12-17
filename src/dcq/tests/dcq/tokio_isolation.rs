use dcq::{validate_append_thread_isolation, DcqError};

#[test]
fn append_thread_not_tokio() {
    validate_append_thread_isolation(true, true, false).expect("isolated append thread");
    let err = validate_append_thread_isolation(true, true, true)
        .expect_err("append on async runtime worker must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}
