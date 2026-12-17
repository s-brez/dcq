use super::*;

#[test]
fn append_buffer_pool_exhaustion_hard_stop_expected() {
    let pool = AppendBufferPool::new(1, 128, true).expect("pool");
    let _lease = pool.acquire_cold_path().expect("lease");
    let err = pool.acquire_cold_path().expect_err("must fail");
    assert!(err.to_string().contains("hard-stop"));
}
