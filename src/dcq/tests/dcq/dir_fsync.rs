use dcq::{validate_directory_flush_policy, DcqError};

#[test]
fn dir_fsync_background_only() {
    validate_directory_flush_policy(true, true, true).expect("background dir fsync");

    let not_background = validate_directory_flush_policy(true, true, false)
        .expect_err("foreground dir fsync forbidden");
    assert!(matches!(not_background, DcqError::FailClosed(_)));

    let missing = validate_directory_flush_policy(true, false, true)
        .expect_err("namespace mutation without directory flush must hard-stop");
    assert!(matches!(missing, DcqError::HardStop(_)));
}
