use dcq::{validate_barrier_thread_contract, DcqError};

#[test]
fn barrier_on_dedicated_thread() {
    validate_barrier_thread_contract(true, true, false).expect("dedicated threads");

    let err = validate_barrier_thread_contract(false, true, false)
        .expect_err("barrier lane must be dedicated");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let err = validate_barrier_thread_contract(true, true, true)
        .expect_err("durability io on async runtime forbidden");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
