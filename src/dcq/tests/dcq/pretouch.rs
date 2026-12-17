use dcq::{
    validate_hugepage_policy, validate_pretouch_policy, HugepagePolicy, HugepagePolicyInput,
    PretouchPolicy,
};

#[test]
fn pretouch_policy_enforced() {
    validate_pretouch_policy(PretouchPolicy {
        stride_bytes: 4096,
        window_bytes: 16384,
        window_max_bytes: Some(32768),
        page_size_bytes: 4096,
        latency_p99_us_max: 1000,
    })
    .expect("pretouch policy");

    assert!(validate_pretouch_policy(PretouchPolicy {
        stride_bytes: 8192,
        window_bytes: 16384,
        window_max_bytes: Some(32768),
        page_size_bytes: 4096,
        latency_p99_us_max: 1000,
    })
    .is_err());

    assert!(validate_pretouch_policy(PretouchPolicy {
        stride_bytes: 4097,
        window_bytes: 16384,
        window_max_bytes: Some(32768),
        page_size_bytes: 4096,
        latency_p99_us_max: 1000,
    })
    .is_err());
}

#[test]
fn hugepage_policy_enforced() {
    validate_hugepage_policy(HugepagePolicyInput {
        certified: true,
        host_class_shared_vcpu: true,
        policy: HugepagePolicy::Disabled,
        thp_backing_ratio_min_active_window: None,
        observed_thp_backing_ratio_active_window: None,
    })
    .expect("shared-vcpu certified");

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
fn thp_backing_ratio_enforced() {
    validate_hugepage_policy(HugepagePolicyInput {
        certified: true,
        host_class_shared_vcpu: false,
        policy: HugepagePolicy::Madvise,
        thp_backing_ratio_min_active_window: Some(0.7),
        observed_thp_backing_ratio_active_window: Some(0.8),
    })
    .expect("ratio gate pass");

    assert!(validate_hugepage_policy(HugepagePolicyInput {
        certified: true,
        host_class_shared_vcpu: false,
        policy: HugepagePolicy::Madvise,
        thp_backing_ratio_min_active_window: Some(0.7),
        observed_thp_backing_ratio_active_window: Some(0.6),
    })
    .is_err());
}
