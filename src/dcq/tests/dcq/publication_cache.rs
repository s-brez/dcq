use dcq::{resolve_mmap_shared_async_committed_boundary, DATA_START};

#[test]
fn manifest_non_authoritative_expected() {
    let durable = DATA_START as u64 + 4_096;
    let visible_hint = durable + 4_096;
    let resolved =
        resolve_mmap_shared_async_committed_boundary(durable, visible_hint, Some(visible_hint))
            .expect("boundary resolution");
    assert_eq!(resolved.durable_committed_end_bytes, durable);
    assert_eq!(resolved.committed_end_bytes, durable);
    assert!(resolved.publication_cache_hint_ignored);
}

#[test]
fn publication_cache_hint_matching_boundary_not_ignored_expected() {
    let durable = DATA_START as u64 + 8_192;
    let resolved = resolve_mmap_shared_async_committed_boundary(durable, durable, Some(durable))
        .expect("boundary resolution");
    assert_eq!(resolved.committed_end_bytes, durable);
    assert!(!resolved.publication_cache_hint_ignored);
}
