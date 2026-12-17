use super::*;

/// Sealed commit block bytes and parsed components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBlock {
    /// Parsed block header.
    pub header: BlockHeader,
    /// Record region bytes.
    pub records_region: Vec<u8>,
    /// Parsed block footer.
    pub footer: BlockFooter,
    /// Full serialized block bytes (header + records + tail pad + footer).
    pub bytes: Vec<u8>,
}

/// Runtime-selected CRC kernel family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrcKernelFamily {
    /// Scalar fallback.
    K0,
    /// x86 SSE4.2 / CRC32C-assisted path.
    K1,
    /// Reserved for a future x86 AVX2/PCLMUL fused implementation.
    K2,
    /// Reserved for a future x86 AVX-512 fused implementation.
    K3,
}

/// Per-size-class CRC32C throughput in GiB/s used by startup gates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Crc32cThroughputGbps {
    /// 64B class.
    pub tiny: f64,
    /// 140B class.
    pub small: f64,
    /// 512B class.
    pub medium: f64,
    /// 1KiB class.
    pub large: f64,
}

impl Crc32cThroughputGbps {
    pub(super) fn finite_and_non_negative(self) -> bool {
        self.tiny.is_finite()
            && self.small.is_finite()
            && self.medium.is_finite()
            && self.large.is_finite()
            && self.tiny >= 0.0
            && self.small >= 0.0
            && self.medium >= 0.0
            && self.large >= 0.0
    }

    pub(super) fn meets_or_exceeds(self, min: Self) -> bool {
        self.tiny >= min.tiny
            && self.small >= min.small
            && self.medium >= min.medium
            && self.large >= min.large
    }
}

/// Runtime policy used by append sealing for append-local gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealRuntimePolicy {
    /// Whether certified fail-closed enforcement is active.
    pub certified: bool,
    /// Whether warmup has completed and strict hot-path gates apply.
    pub warmup_complete: bool,
    /// Control-lane attestation hint for append-thread runtime placement.
    ///
    /// `seal_homogeneous_block_into` intentionally does not enforce this field
    /// on the writer path; startup/drift control lanes enforce isolation via
    /// `validate_append_thread_isolation`.
    pub append_on_async_runtime_worker: bool,
    /// Control-lane attestation hint for observed append-lane syscalls.
    ///
    /// `seal_homogeneous_block_into` intentionally does not enforce this field
    /// on the writer path; startup/drift control lanes enforce syscall policy
    /// via `enforce_hot_path_policy`.
    pub observed_hot_path_syscalls: u64,
    /// Optional tier identity used to enforce tier-specific record-kind contracts.
    pub dcq_kind: Option<DcqKind>,
    /// Startup-selected CRC kernel family for append sealing.
    ///
    /// For certified post-warmup sealing with single-pass CRC required, this
    /// must be explicitly set from startup dispatch selection.
    pub selected_crc_kernel_family: Option<CrcKernelFamily>,
    /// Normalized-candidate-log non-temporal store cutoff in bytes (`0` disables).
    pub streaming_store_cutoff_bytes: u32,
    /// Raw-tier non-temporal store cutoff in bytes (`0` disables).
    pub raw_streaming_store_cutoff_bytes: u32,
    /// Startup/runtime attestation that non-temporal copy + ordering fence
    /// enforcement is active when cutoffs are non-zero.
    pub streaming_store_runtime_verified: bool,
}

impl SealRuntimePolicy {
    /// Cold-path policy (diagnostic mode).
    pub const fn cold_path() -> Self {
        Self {
            certified: false,
            warmup_complete: false,
            append_on_async_runtime_worker: false,
            observed_hot_path_syscalls: 0,
            dcq_kind: None,
            selected_crc_kernel_family: None,
            streaming_store_cutoff_bytes: 0,
            raw_streaming_store_cutoff_bytes: 0,
            streaming_store_runtime_verified: false,
        }
    }

    /// Runtime no-backpressure append policy.
    ///
    /// This is the steady-state DCQ append lane shape: caller-provided buffers
    /// must already be large enough, and sealing fails closed if a post-warmup
    /// append would grow them.
    pub const fn no_bp_hot_path(dcq_kind: DcqKind) -> Self {
        Self {
            warmup_complete: true,
            dcq_kind: Some(dcq_kind),
            ..Self::cold_path()
        }
    }

    /// Return a copy of this policy with an explicit startup-selected CRC
    /// kernel family.
    pub const fn with_selected_crc_kernel_family(self, kernel: CrcKernelFamily) -> Self {
        Self {
            selected_crc_kernel_family: Some(kernel),
            ..self
        }
    }
}

/// Hot-path syscall/alloc policy diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotPathDiagnostics {
    /// Observed syscall names.
    pub observed_syscalls: Vec<String>,
    /// Observed allocation count.
    pub observed_alloc_count: u64,
    /// Observed lock acquisitions on the writer hot path.
    pub observed_lock_count: u64,
    /// Observed formatting/logging/tracing operations on the writer hot path.
    pub observed_formatting_count: u64,
    /// Observed shared atomic read-modify-write operations on the writer hot path.
    pub observed_atomic_rmw_count: u64,
}

/// Hot-path observation counters from deterministic startup/drift probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HotPathObservationCounts {
    /// Observed allocation count.
    pub observed_alloc_count: u64,
    /// Observed lock acquisitions on the writer hot path.
    pub observed_lock_count: u64,
    /// Observed formatting/logging/tracing operations on the writer hot path.
    pub observed_formatting_count: u64,
    /// Observed shared atomic read-modify-write operations on the writer hot path.
    pub observed_atomic_rmw_count: u64,
}

const SHARED_VCPU_WAKE_SYSCALL_ALLOWLIST: [&str; 2] = ["futex", "sched_yield"];

fn is_shared_vcpu_wake_syscall_allowed(syscall: &str) -> bool {
    SHARED_VCPU_WAKE_SYSCALL_ALLOWLIST.contains(&syscall)
}

/// Enforce hot-path policy.
pub fn enforce_hot_path_policy(
    _certified: bool,
    warmup_complete: bool,
    allow_shared_vcpu_wake_syscalls: bool,
    observed_syscalls: &[&str],
    observed_counts: HotPathObservationCounts,
) -> Result<HotPathDiagnostics> {
    // Kept for call-site compatibility; post-warmup enforcement applies to all runs.
    let diagnostics = HotPathDiagnostics {
        observed_syscalls: observed_syscalls
            .iter()
            .map(|value| (*value).to_string())
            .collect(),
        observed_alloc_count: observed_counts.observed_alloc_count,
        observed_lock_count: observed_counts.observed_lock_count,
        observed_formatting_count: observed_counts.observed_formatting_count,
        observed_atomic_rmw_count: observed_counts.observed_atomic_rmw_count,
    };

    if warmup_complete {
        let unexpected_syscall_observed = if allow_shared_vcpu_wake_syscalls {
            observed_syscalls
                .iter()
                .any(|syscall| !is_shared_vcpu_wake_syscall_allowed(syscall))
        } else {
            !observed_syscalls.is_empty()
        };
        if unexpected_syscall_observed {
            return Err(DcqError::HardStop(
                "syscalls observed on append hot path after warmup",
            ));
        }
        if observed_counts.observed_alloc_count > 0 {
            return Err(DcqError::HardStop(
                "allocations observed on append hot path after warmup",
            ));
        }
        if observed_counts.observed_lock_count > 0 {
            return Err(DcqError::HardStop(
                "locks observed on append hot path after warmup",
            ));
        }
        if observed_counts.observed_formatting_count > 0 {
            return Err(DcqError::HardStop(
                "formatting/logging/tracing observed on append hot path after warmup",
            ));
        }
        if observed_counts.observed_atomic_rmw_count > 0 {
            return Err(DcqError::HardStop(
                "shared atomic read-modify-write observed on append hot path after warmup",
            ));
        }
    }
    Ok(diagnostics)
}

/// Validate append-thread runtime isolation from async executors.
pub fn validate_append_thread_isolation(
    certified: bool,
    warmup_complete: bool,
    append_on_async_runtime_worker: bool,
) -> Result<()> {
    if certified && warmup_complete && append_on_async_runtime_worker {
        return Err(DcqError::HardStop(
            "append hot path must not execute on async runtime worker threads",
        ));
    }
    Ok(())
}

/// Validate page-aligned durability boundary for terminal blocks.
pub fn validate_page_aligned_durability_boundary(
    terminal_block_end_offset: u64,
    page_size: u64,
) -> Result<()> {
    if page_size == 0 {
        return Err(DcqError::InvalidFormat(
            "page_size",
            "must be greater than zero",
        ));
    }
    if !terminal_block_end_offset.is_multiple_of(page_size) {
        return Err(DcqError::HardStop(
            "terminal durability boundary must be page-aligned",
        ));
    }
    Ok(())
}

/// Writer liveness monitor.
#[derive(Debug, Clone)]
pub struct WriterLivenessMonitor {
    timeout: Option<Duration>,
    last_progress: Instant,
}

impl WriterLivenessMonitor {
    /// Create a liveness monitor.
    pub fn new(timeout: Option<Duration>) -> Self {
        Self {
            timeout,
            last_progress: Instant::now(),
        }
    }

    /// Mark commit progress.
    pub fn mark_progress(&mut self) {
        self.last_progress = Instant::now();
    }

    /// Check liveness and hard-stop when timeout is exceeded.
    pub fn check(&self) -> Result<()> {
        let Some(timeout) = self.timeout else {
            return Ok(());
        };
        if self.last_progress.elapsed() > timeout {
            return Err(DcqError::HardStop(
                "writer_liveness_timeout exceeded without commit progress",
            ));
        }
        Ok(())
    }
}
