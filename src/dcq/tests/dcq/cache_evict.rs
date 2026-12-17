use dcq::{
    publish_publisher_cache_eviction_range, publish_scrub_cache_eviction_range,
    CacheEvictionClampInput, CacheEvictionCoordinator, CacheEvictionRequest, DcqError,
};

#[test]
fn scrub_publish_only() {
    let mut coordinator = CacheEvictionCoordinator::new();
    publish_scrub_cache_eviction_range(
        &mut coordinator,
        CacheEvictionRequest {
            segment_id: 11,
            start: 4096,
            end: 8192,
        },
        false,
    )
    .expect("publish via coordinator");
    assert_eq!(coordinator.depth(), 1);

    let err = publish_scrub_cache_eviction_range(
        &mut coordinator,
        CacheEvictionRequest {
            segment_id: 12,
            start: 8192,
            end: 12288,
        },
        true,
    )
    .expect_err("direct dontneed path is forbidden");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn publisher_replay_publish_clamps_and_forbids_direct_dontneed_expected() {
    let mut coordinator = CacheEvictionCoordinator::new();
    let published = publish_publisher_cache_eviction_range(
        &mut coordinator,
        CacheEvictionClampInput {
            segment_id: 13,
            start: 0,
            end: 32 * 1024,
            committed_end_bytes: 32 * 1024,
            safe_evict_end_bytes: 20 * 1024,
            cache_hot_window_bytes: 4 * 1024,
            page_size_bytes: 4096,
        },
        false,
    )
    .expect("publisher path");
    assert_eq!(
        published,
        Some(CacheEvictionRequest {
            segment_id: 13,
            start: 0,
            end: 16 * 1024,
        })
    );

    let err = publish_publisher_cache_eviction_range(
        &mut coordinator,
        CacheEvictionClampInput {
            segment_id: 14,
            start: 0,
            end: 8192,
            committed_end_bytes: 8192,
            safe_evict_end_bytes: 8192,
            cache_hot_window_bytes: 0,
            page_size_bytes: 4096,
        },
        true,
    )
    .expect_err("publisher direct dontneed must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
