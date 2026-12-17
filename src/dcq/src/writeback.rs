//! Proactive writeback, pretouch, and cache-eviction helpers.

use std::collections::VecDeque;

use crate::error::{DcqError, Result};

/// Pretouch policy inputs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PretouchPolicy {
    /// Pretouch stride.
    pub stride_bytes: u64,
    /// Pretouch window.
    pub window_bytes: u64,
    /// Maximum pretouch distance; defaults to `2 * window_bytes` when omitted.
    pub window_max_bytes: Option<u64>,
    /// Runtime page size in bytes.
    pub page_size_bytes: u64,
    /// Certified threshold for p99 latency.
    pub latency_p99_us_max: u64,
}

/// Track proactive writeback progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WritebackCursors {
    /// Submitted bytes.
    pub submitted_bytes: u64,
    /// Completed bytes.
    pub completed_bytes: u64,
}

impl WritebackCursors {
    /// Update submitted/completed monotonic counters.
    pub fn update(&mut self, submitted_bytes: u64, completed_bytes: u64) -> Result<()> {
        if submitted_bytes < self.submitted_bytes || completed_bytes < self.completed_bytes {
            return Err(DcqError::FailClosed("writeback cursors must be monotonic"));
        }
        if completed_bytes > submitted_bytes {
            return Err(DcqError::FailClosed(
                "writeback completed_bytes cannot exceed submitted_bytes",
            ));
        }
        self.submitted_bytes = submitted_bytes;
        self.completed_bytes = completed_bytes;
        Ok(())
    }
}

/// Validate pretouch policy configuration.
pub fn validate_pretouch_policy(policy: PretouchPolicy) -> Result<()> {
    if policy.page_size_bytes == 0 || policy.stride_bytes == 0 || policy.window_bytes == 0 {
        return Err(DcqError::InvalidFormat(
            "pretouch_page/stride/window",
            "must be greater than zero",
        ));
    }
    if !policy.stride_bytes.is_multiple_of(policy.page_size_bytes)
        || !policy.window_bytes.is_multiple_of(policy.page_size_bytes)
    {
        return Err(DcqError::InvalidFormat(
            "pretouch_stride/window",
            "must be a multiple of page size",
        ));
    }
    if policy.stride_bytes > policy.page_size_bytes {
        return Err(DcqError::InvalidFormat(
            "pretouch_stride_bytes",
            "must be <= page size so every page in the claimed runway is touched",
        ));
    }
    let resolved_window_max = policy
        .window_max_bytes
        .unwrap_or_else(|| policy.window_bytes.saturating_mul(2));
    if resolved_window_max < policy.window_bytes {
        return Err(DcqError::InvalidFormat(
            "pretouch_window_max_bytes",
            "must be >= pretouch_window_bytes",
        ));
    }
    if !resolved_window_max.is_multiple_of(policy.page_size_bytes) {
        return Err(DcqError::InvalidFormat(
            "pretouch_window_max_bytes",
            "must be a multiple of page size",
        ));
    }
    Ok(())
}

/// Validate observed pretouch latency.
pub fn validate_pretouch_latency(
    certified: bool,
    observed_p99_us: u64,
    max_allowed_us: u64,
) -> Result<()> {
    if certified && observed_p99_us > max_allowed_us {
        return Err(DcqError::FailClosed(
            "pretouch p99 latency exceeded certified threshold",
        ));
    }
    Ok(())
}

/// Validate combined pretouch startup/runtime gate inputs.
pub fn validate_pretouch_runtime_gate(
    certified: bool,
    policy: PretouchPolicy,
    observed_p99_us: Option<u64>,
) -> Result<()> {
    validate_pretouch_policy(policy)?;
    let observed_p99_us = match observed_p99_us {
        Some(value) => value,
        None if certified => {
            return Err(DcqError::FailClosed(
                "certified pretouch runtime gate requires observed p99 latency",
            ));
        }
        None => policy.latency_p99_us_max,
    };
    validate_pretouch_latency(certified, observed_p99_us, policy.latency_p99_us_max)
}

/// Runtime inputs for AWSP pinning policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwspPinningPolicyInput {
    /// Whether runtime is on bare-metal class hardware.
    pub bare_metal: bool,
    /// Whether AWSP pinning is enabled for this partition/profile.
    pub awsp_enabled: bool,
    /// Whether append threads attempted pinning syscalls.
    pub append_thread_pinning_syscall: bool,
    /// Whether pinning syscalls execute on background lanes only.
    pub pinning_syscalls_on_background_lane: bool,
}

/// Validate AWSP pinning policy.
pub fn validate_awsp_pinning_policy(input: AwspPinningPolicyInput) -> Result<()> {
    if input.bare_metal && !input.awsp_enabled {
        return Err(DcqError::FailClosed(
            "AWSP pinning is mandatory on bare-metal profiles",
        ));
    }
    if input.append_thread_pinning_syscall {
        return Err(DcqError::HardStop(
            "append threads must not issue working-set pinning syscalls",
        ));
    }
    if input.awsp_enabled && !input.pinning_syscalls_on_background_lane {
        return Err(DcqError::FailClosed(
            "AWSP pinning syscalls must execute on background lanes only",
        ));
    }
    Ok(())
}

/// Hugepage policy labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HugepagePolicy {
    /// Disable hugepage hints.
    Disabled,
    /// Use THP madvise hints.
    Madvise,
    /// Use hugetlbfs mappings.
    Hugetlbfs,
}

/// Runtime inputs for hugepage-policy validation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HugepagePolicyInput {
    /// Whether certified policy is active.
    pub certified: bool,
    /// Whether runtime host class is shared-vCPU.
    pub host_class_shared_vcpu: bool,
    /// Selected hugepage policy.
    pub policy: HugepagePolicy,
    /// Optional minimum THP backing ratio for active window.
    pub thp_backing_ratio_min_active_window: Option<f64>,
    /// Optional observed THP backing ratio for active window.
    pub observed_thp_backing_ratio_active_window: Option<f64>,
}

/// Validate hugepage policy and THP active-window ratio gates.
pub fn validate_hugepage_policy(input: HugepagePolicyInput) -> Result<()> {
    if let Some(ratio) = input.thp_backing_ratio_min_active_window {
        if !(0.0..=1.0).contains(&ratio) {
            return Err(DcqError::InvalidFormat(
                "thp_backing_ratio_min_active_window",
                "must be within [0.0, 1.0]",
            ));
        }
    }
    if let Some(ratio) = input.observed_thp_backing_ratio_active_window {
        if !(0.0..=1.0).contains(&ratio) {
            return Err(DcqError::InvalidFormat(
                "observed_thp_backing_ratio_active_window",
                "must be within [0.0, 1.0]",
            ));
        }
    }

    if !input.certified {
        return Ok(());
    }

    if input.host_class_shared_vcpu {
        if input.thp_backing_ratio_min_active_window.is_some() {
            return Err(DcqError::FailClosed(
                "shared-vCPU certified profiles must not require THP backing ratio minimums",
            ));
        }
        return Ok(());
    }

    if input.policy == HugepagePolicy::Madvise {
        let Some(min_ratio) = input.thp_backing_ratio_min_active_window else {
            return Err(DcqError::FailClosed(
                "bare-metal certified madvise policy requires thp_backing_ratio_min_active_window",
            ));
        };
        if let Some(observed_ratio) = input.observed_thp_backing_ratio_active_window {
            if observed_ratio < min_ratio {
                return Err(DcqError::FailClosed(
                    "THP backing ratio below certified minimum for active window",
                ));
            }
        }
    }
    Ok(())
}

/// One cache eviction request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheEvictionRequest {
    /// Segment id.
    pub segment_id: u64,
    /// Start byte.
    pub start: u64,
    /// End byte (exclusive).
    pub end: u64,
}

/// Inputs for deterministic cache-eviction range clamping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheEvictionClampInput {
    /// Segment id.
    pub segment_id: u64,
    /// Requested range start byte.
    pub start: u64,
    /// Requested range end byte (exclusive).
    pub end: u64,
    /// Current committed boundary.
    pub committed_end_bytes: u64,
    /// Coordinator `safe_evict_end` boundary.
    pub safe_evict_end_bytes: u64,
    /// Configured hot-cache window behind `safe_evict_end`.
    pub cache_hot_window_bytes: u64,
    /// Runtime page size in bytes.
    pub page_size_bytes: u64,
}

#[inline]
fn align_down(value: u64, alignment: u64) -> u64 {
    value - (value % alignment)
}

#[inline]
fn align_up(value: u64, alignment: u64) -> Option<u64> {
    let rem = value % alignment;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(alignment - rem)
    }
}

/// Clamp a cache-eviction request to committed and hot-window-safe boundaries.
///
/// Returns `Ok(None)` when the requested range is fully inside the retained
/// hot window and therefore has no evictable prefix.
pub fn clamp_cache_eviction_request(
    input: CacheEvictionClampInput,
) -> Result<Option<CacheEvictionRequest>> {
    if input.page_size_bytes == 0 {
        return Err(DcqError::InvalidFormat(
            "cache_eviction_page_size_bytes",
            "must be greater than zero",
        ));
    }
    if input.end <= input.start {
        return Err(DcqError::InvalidFormat(
            "cache_eviction_range",
            "end must be greater than start",
        ));
    }
    if input.end > input.committed_end_bytes {
        return Err(DcqError::HardStop(
            "publisher replay range must remain <= committed_end_bytes",
        ));
    }
    if input.safe_evict_end_bytes > input.committed_end_bytes {
        return Err(DcqError::FailClosed(
            "cache-eviction safe_evict_end_bytes cannot exceed committed_end_bytes",
        ));
    }
    if input.cache_hot_window_bytes > 0
        && !input
            .cache_hot_window_bytes
            .is_multiple_of(input.page_size_bytes)
    {
        return Err(DcqError::InvalidFormat(
            "cache_hot_window_bytes",
            "must be page-aligned when non-zero",
        ));
    }

    let aligned_start = align_down(input.start, input.page_size_bytes);
    let aligned_end = align_up(input.end, input.page_size_bytes).ok_or(DcqError::FailClosed(
        "cache-eviction range alignment overflow",
    ))?;
    let evict_limit = if input.cache_hot_window_bytes > 0 {
        input
            .safe_evict_end_bytes
            .saturating_sub(input.cache_hot_window_bytes)
    } else {
        input.safe_evict_end_bytes
    };
    let evict_limit_aligned = align_down(evict_limit, input.page_size_bytes);
    let clamped_end = aligned_end.min(evict_limit_aligned);
    if clamped_end <= aligned_start {
        return Ok(None);
    }

    Ok(Some(CacheEvictionRequest {
        segment_id: input.segment_id,
        start: aligned_start,
        end: clamped_end,
    }))
}

/// In-process cache-eviction coordinator.
#[derive(Debug, Default)]
pub struct CacheEvictionCoordinator {
    queue: VecDeque<CacheEvictionRequest>,
}

impl CacheEvictionCoordinator {
    /// Create empty coordinator.
    pub const fn new() -> Self {
        Self {
            queue: VecDeque::new(),
        }
    }

    /// Enqueue one eviction range.
    pub fn enqueue(&mut self, request: CacheEvictionRequest) -> Result<()> {
        if request.end <= request.start {
            return Err(DcqError::InvalidFormat(
                "cache_eviction_range",
                "end must be greater than start",
            ));
        }
        self.queue.push_back(request);
        Ok(())
    }

    /// Drain all queued requests.
    pub fn drain_all(&mut self) -> Vec<CacheEvictionRequest> {
        self.queue.drain(..).collect()
    }

    /// Pending queue depth.
    pub fn depth(&self) -> usize {
        self.queue.len()
    }
}

/// Publish one publisher-replay cache-eviction range via the coordinator.
pub fn publish_publisher_cache_eviction_range(
    coordinator: &mut CacheEvictionCoordinator,
    clamp_input: CacheEvictionClampInput,
    direct_dontneed_attempted: bool,
) -> Result<Option<CacheEvictionRequest>> {
    if direct_dontneed_attempted {
        return Err(DcqError::FailClosed(
            "publisher tailer must not issue direct DONTNEED; publish via cache-eviction coordinator only",
        ));
    }
    let clamped = clamp_cache_eviction_request(clamp_input)?;
    if let Some(request) = clamped {
        coordinator.enqueue(request)?;
        return Ok(Some(request));
    }
    Ok(None)
}
