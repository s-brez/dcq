use super::*;

#[test]
fn append_buffer_pool_hot_path_lock_forbidden_expected() {
    let pool = AppendBufferPool::new(1, 128, true).expect("pool");
    let err = pool
        .acquire_for_writer_hot_path(true, true)
        .expect_err("writer hot path must reject mutex pool");
    assert!(err.to_string().contains("hard-stop"));
}
