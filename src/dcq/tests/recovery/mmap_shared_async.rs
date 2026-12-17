use super::*;

#[test]
fn mmap_shared_async_boundary_ignores_publication_cache_hint_expected() {
    let durable = DATA_START as u64 + 4_096;
    let visible_hint = durable + 4_096;
    let resolved =
        resolve_mmap_shared_async_committed_boundary(durable, visible_hint, Some(visible_hint))
            .expect("boundary");
    assert_eq!(resolved.durable_committed_end_bytes, durable);
    assert_eq!(resolved.committed_end_bytes, durable);
    assert!(resolved.publication_cache_hint_ignored);
}
