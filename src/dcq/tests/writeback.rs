use dcq::{
    clamp_cache_eviction_request, publish_publisher_cache_eviction_range, validate_hugepage_policy,
    validate_pretouch_latency, validate_pretouch_policy, validate_pretouch_runtime_gate,
    CacheEvictionClampInput, CacheEvictionCoordinator, CacheEvictionRequest, DcqError,
    HugepagePolicy, HugepagePolicyInput, PretouchPolicy, WritebackCursors,
};

#[test]
fn pretouch_policy_validation_expected() {
    validate_pretouch_policy(PretouchPolicy {
        stride_bytes: 4096,
        window_bytes: 4096,
        window_max_bytes: Some(8192),
        page_size_bytes: 4096,
        latency_p99_us_max: 1000,
    })
    .expect("valid");
    assert!(validate_pretouch_policy(PretouchPolicy {
        stride_bytes: 4096,
        window_bytes: 4096,
        window_max_bytes: Some(2048),
        page_size_bytes: 4096,
        latency_p99_us_max: 1000,
    })
    .is_err());
    assert!(validate_pretouch_policy(PretouchPolicy {
        stride_bytes: 8192,
        window_bytes: 8192,
        window_max_bytes: Some(16_384),
        page_size_bytes: 4096,
        latency_p99_us_max: 1000,
    })
    .is_err());
}

#[test]
fn pretouch_latency_certified_gate_expected() {
    validate_pretouch_latency(false, 2_000, 1_000).expect("non-certified diagnostic");
    let err = validate_pretouch_latency(true, 2_000, 1_000).expect_err("must fail closed");
    assert!(err.to_string().contains("fail-closed"));
}

#[test]
fn pretouch_runtime_gate_requires_observed_p99_when_certified_expected() {
    let policy = PretouchPolicy {
        stride_bytes: 4096,
        window_bytes: 8192,
        window_max_bytes: Some(16_384),
        page_size_bytes: 4096,
        latency_p99_us_max: 1000,
    };
    assert!(validate_pretouch_runtime_gate(true, policy, None).is_err());
    validate_pretouch_runtime_gate(true, policy, Some(900)).expect("certified pass");
}

#[test]
fn writeback_cursors_monotonic_expected() {
    let mut wm = WritebackCursors::default();
    wm.update(100, 50).expect("update1");
    wm.update(150, 100).expect("update2");
    assert!(wm.update(120, 100).is_err());
    assert!(wm.update(200, 250).is_err());
}

#[test]
fn cache_eviction_queue_roundtrip_expected() {
    let mut coordinator = CacheEvictionCoordinator::new();
    coordinator
        .enqueue(CacheEvictionRequest {
            segment_id: 1,
            start: 0,
            end: 4096,
        })
        .expect("enqueue");
    assert_eq!(coordinator.depth(), 1);
    let drained = coordinator.drain_all();
    assert_eq!(drained.len(), 1);
    assert_eq!(coordinator.depth(), 0);
}

#[test]
fn hugepage_policy_enforced_expected() {
    validate_hugepage_policy(HugepagePolicyInput {
        certified: true,
        host_class_shared_vcpu: true,
        policy: HugepagePolicy::Disabled,
        thp_backing_ratio_min_active_window: None,
        observed_thp_backing_ratio_active_window: None,
    })
    .expect("shared-vcpu certified policy");

    assert!(validate_hugepage_policy(HugepagePolicyInput {
        certified: true,
        host_class_shared_vcpu: false,
        policy: HugepagePolicy::Madvise,
        thp_backing_ratio_min_active_window: None,
        observed_thp_backing_ratio_active_window: Some(0.9),
    })
    .is_err());
}

#[test]
fn thp_backing_ratio_enforced_expected() {
    validate_hugepage_policy(HugepagePolicyInput {
        certified: true,
        host_class_shared_vcpu: false,
        policy: HugepagePolicy::Madvise,
        thp_backing_ratio_min_active_window: Some(0.7),
        observed_thp_backing_ratio_active_window: Some(0.8),
    })
    .expect("ratio meets minimum");

    assert!(validate_hugepage_policy(HugepagePolicyInput {
        certified: true,
        host_class_shared_vcpu: false,
        policy: HugepagePolicy::Madvise,
        thp_backing_ratio_min_active_window: Some(0.7),
        observed_thp_backing_ratio_active_window: Some(0.6),
    })
    .is_err());
}

#[test]
fn cache_eviction_clamp_obeys_committed_and_hot_window_expected() {
    let clamped = clamp_cache_eviction_request(CacheEvictionClampInput {
        segment_id: 9,
        start: 0,
        end: 32 * 1024,
        committed_end_bytes: 32 * 1024,
        safe_evict_end_bytes: 20 * 1024,
        cache_hot_window_bytes: 4 * 1024,
        page_size_bytes: 4096,
    })
    .expect("clamp");
    assert_eq!(
        clamped,
        Some(CacheEvictionRequest {
            segment_id: 9,
            start: 0,
            end: 16 * 1024,
        })
    );
}

#[test]
fn publisher_cache_eviction_publish_requires_coordinator_path_expected() {
    let mut coordinator = CacheEvictionCoordinator::new();
    let published = publish_publisher_cache_eviction_range(
        &mut coordinator,
        CacheEvictionClampInput {
            segment_id: 5,
            start: 0,
            end: 8192,
            committed_end_bytes: 8192,
            safe_evict_end_bytes: 8192,
            cache_hot_window_bytes: 0,
            page_size_bytes: 4096,
        },
        false,
    )
    .expect("published");
    assert_eq!(
        published,
        Some(CacheEvictionRequest {
            segment_id: 5,
            start: 0,
            end: 8192,
        })
    );
    assert_eq!(coordinator.depth(), 1);

    let err = publish_publisher_cache_eviction_range(
        &mut coordinator,
        CacheEvictionClampInput {
            segment_id: 5,
            start: 0,
            end: 8192,
            committed_end_bytes: 8192,
            safe_evict_end_bytes: 8192,
            cache_hot_window_bytes: 0,
            page_size_bytes: 4096,
        },
        true,
    )
    .expect_err("direct dontneed must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
