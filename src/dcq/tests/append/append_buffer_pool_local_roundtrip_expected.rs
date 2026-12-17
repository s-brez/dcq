use super::*;

#[test]
fn append_buffer_pool_local_roundtrip_expected() {
    let mut pool = AppendBufferPoolLocal::new(1, 128, true).expect("pool");
    assert_eq!(pool.available(), 1);
    {
        let mut lease = pool.acquire().expect("lease");
        lease.as_mut_slice()[0] = 7;
    }
    assert_eq!(pool.available(), 1);
}
