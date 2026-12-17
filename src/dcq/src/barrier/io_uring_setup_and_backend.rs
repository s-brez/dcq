/// Observed io_uring setup-flag state for one storage key.
///
/// This startup-only observation is exported for tuning-report emission so
/// certified runs can attest the effective setup-flag set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoUringSetupFlagsObservation {
    /// Canonical storage key path (typically segment parent directory).
    pub storage_key: String,
    /// Effective setup-flag mask returned by kernel.
    pub effective_flags_mask: u32,
    /// Required setup-flag mask enforced by DCQ.
    pub required_flags_mask: u32,
    /// Optional setup-flag mask requested by DCQ.
    pub optional_flags_requested_mask: u32,
    /// Optional setup flags that are enabled in the effective set.
    pub optional_flags_enabled_mask: u32,
    /// Optional setup flags requested but missing in the effective set.
    pub optional_flags_missing_mask: u32,
    /// Whether startup had to downgrade from requested optional flags.
    pub optional_downgraded: bool,
}

#[cfg(target_os = "linux")]
fn io_uring_setup_flags_registry() -> &'static Mutex<HashMap<PathBuf, IoUringSetupFlagsObservation>>
{
    IO_URING_SETUP_FLAGS_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(target_os = "linux")]
fn build_io_uring_setup_flags_observation(
    storage_key: &Path,
    effective_flags_mask: u32,
) -> IoUringSetupFlagsObservation {
    let optional_flags_requested_mask = IO_URING_OPTIONAL_SETUP_FLAGS;
    let optional_flags_enabled_mask = effective_flags_mask & optional_flags_requested_mask;
    let optional_flags_missing_mask = optional_flags_requested_mask & !optional_flags_enabled_mask;
    IoUringSetupFlagsObservation {
        storage_key: storage_key.to_string_lossy().into_owned(),
        effective_flags_mask,
        required_flags_mask: IO_URING_REQUIRED_SETUP_FLAGS,
        optional_flags_requested_mask,
        optional_flags_enabled_mask,
        optional_flags_missing_mask,
        optional_downgraded: optional_flags_missing_mask != 0,
    }
}

#[cfg(target_os = "linux")]
fn record_io_uring_setup_flags_observation(
    storage_key: &Path,
    effective_flags_mask: u32,
) -> Result<()> {
    let observation = build_io_uring_setup_flags_observation(storage_key, effective_flags_mask);
    let mut guard = io_uring_setup_flags_registry()
        .lock()
        .map_err(|_| DcqError::FailClosed("io_uring setup flags registry mutex poisoned"))?;
    guard.insert(storage_key.to_path_buf(), observation);
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn snapshot_io_uring_setup_flags_observations() -> Vec<IoUringSetupFlagsObservation> {
    let Ok(guard) = io_uring_setup_flags_registry().lock() else {
        return Vec::new();
    };
    let mut observations = guard.values().cloned().collect::<Vec<_>>();
    observations.sort_by(|lhs, rhs| lhs.storage_key.cmp(&rhs.storage_key));
    observations
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn snapshot_io_uring_setup_flags_observations() -> Vec<IoUringSetupFlagsObservation> {
    Vec::new()
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn clear_io_uring_setup_flags_observations_for_tests() {
    if let Some(registry) = IO_URING_SETUP_FLAGS_REGISTRY.get() {
        if let Ok(mut guard) = registry.lock() {
            guard.clear();
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn insert_io_uring_setup_flags_observation_for_tests(
    storage_key: &Path,
    effective_flags_mask: u32,
) -> Result<()> {
    record_io_uring_setup_flags_observation(storage_key, effective_flags_mask)
}

fn durability_hard_stop(message: &'static str) -> DcqError {
    DcqError::HardStop(message)
}

fn atomic_max(target: &AtomicU64, value: u64) {
    let mut current = target.load(Ordering::Relaxed);
    while value > current {
        match target.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
}

fn parse_backend_lock_value(raw: &str) -> Result<BarrierBackend> {
    match raw {
        "syscall" => Ok(BarrierBackend::Syscall),
        "io_uring" => Ok(BarrierBackend::IoUring),
        _ => Err(DcqError::FailClosed(
            "DCQ_CERTIFIED_BARRIER_BACKEND must be one of: syscall, io_uring",
        )),
    }
}

const fn compile_time_certified_backend_lock() -> Option<BarrierBackend> {
    #[cfg(feature = "cert_profile_bare_metal")]
    {
        return Some(BarrierBackend::IoUring);
    }
    #[cfg(any(feature = "cert_profile_shared_vcpu", feature = "cert_profile_windows"))]
    {
        return Some(BarrierBackend::Syscall);
    }
    #[allow(unreachable_code)]
    None
}

fn certified_backend_lock() -> Result<Option<BarrierBackend>> {
    if let Some(cached) = CERTIFIED_BARRIER_BACKEND_LOCK.get() {
        return Ok(*cached);
    }
    let compile_time_lock = compile_time_certified_backend_lock();
    let configured = match option_env!("DCQ_CERTIFIED_BARRIER_BACKEND") {
        None => compile_time_lock,
        Some(raw) => {
            let parsed = parse_backend_lock_value(raw)?;
            if let Some(required) = compile_time_lock {
                if parsed != required {
                    return Err(DcqError::FailClosed(
                        "compile-time certified backend lock conflicts with DCQ_CERTIFIED_BARRIER_BACKEND",
                    ));
                }
            }
            Some(parsed)
        }
    };
    let _ = CERTIFIED_BARRIER_BACKEND_LOCK.set(configured);
    Ok(*CERTIFIED_BARRIER_BACKEND_LOCK
        .get()
        .expect("backend lock set"))
}

fn enforce_certified_backend_lock(backend: BarrierBackend) -> Result<()> {
    if let Some(required) = certified_backend_lock()? {
        if backend != required {
            return Err(DcqError::FailClosed(
                "certified build backend lock mismatch; runtime backend switching forbidden",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SegmentGenerationKey {
    canonical_path: PathBuf,
    file_id: u64,
    segment_gen: u16,
}

fn segment_generation_key(segment_path: &Path) -> Result<(SegmentGenerationKey, u64)> {
    Ok(segment_key_from_header(
        segment_path,
        &read_segment_header(segment_path)?,
    ))
}

fn segment_key_from_header(
    segment_path: &Path,
    header: &crate::SegmentHeader,
) -> (SegmentGenerationKey, u64) {
    (
        SegmentGenerationKey {
            canonical_path: std::fs::canonicalize(segment_path)
                .unwrap_or_else(|_| segment_path.to_path_buf()),
            file_id: header.file_id,
            segment_gen: header.segment_gen,
        },
        header.capacity_bytes,
    )
}

fn map_barrier_key_error(err: DcqError) -> DcqError {
    match err {
        DcqError::Io(_) => durability_hard_stop("barrier lane failed to open segment file"),
        other => other,
    }
}

fn map_writeback_key_error(err: DcqError) -> DcqError {
    match err {
        DcqError::Io(_) => DcqError::HardStop("writeback segment open failed"),
        other => other,
    }
}

fn incident_ledger_append_locks() -> &'static Mutex<HashMap<PathBuf, Arc<Mutex<()>>>> {
    INCIDENT_LEDGER_APPEND_LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn incident_ledger_lock_key(ledger_path: &Path) -> PathBuf {
    match (ledger_path.parent(), ledger_path.file_name()) {
        (Some(parent), Some(file_name)) => std::fs::canonicalize(parent)
            .unwrap_or_else(|_| parent.to_path_buf())
            .join(file_name),
        _ => std::fs::canonicalize(ledger_path).unwrap_or_else(|_| ledger_path.to_path_buf()),
    }
}

fn incident_ledger_append_lock(ledger_path: &Path) -> Result<Arc<Mutex<()>>> {
    let key = incident_ledger_lock_key(ledger_path);
    let mut guard = incident_ledger_append_locks()
        .lock()
        .map_err(|_| DcqError::FailClosed("incident ledger append-lock registry poisoned"))?;
    Ok(guard
        .entry(key)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone())
}

fn marker_dirty_self_test_required(segment_key: &SegmentGenerationKey) -> bool {
    COMMIT_MARKER_DIRTY_SELF_TEST_DONE.with(|registry| !registry.borrow().contains(segment_key))
}

fn mark_marker_dirty_self_test_done(segment_key: &SegmentGenerationKey) {
    COMMIT_MARKER_DIRTY_SELF_TEST_DONE.with(|registry| {
        registry.borrow_mut().insert(segment_key.clone());
    });
}

fn read_commit_marker_region(file: &mut std::fs::File) -> Result<[u8; COMMIT_MARKER_REGION_BYTES]> {
    let mut region = [0u8; COMMIT_MARKER_REGION_BYTES];
    file.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64))
        .map_err(|_| durability_hard_stop("CommitMarker region seek failed"))?;
    file.read_exact(&mut region)
        .map_err(|_| durability_hard_stop("CommitMarker region read failed"))?;
    Ok(region)
}

fn marker_pages_dirtied(
    before: &[u8; COMMIT_MARKER_REGION_BYTES],
    after: &[u8; COMMIT_MARKER_REGION_BYTES],
) -> u64 {
    before
        .chunks_exact(COMMIT_MARKER_SLOT_BYTES)
        .zip(after.chunks_exact(COMMIT_MARKER_SLOT_BYTES))
        .filter(|(lhs, rhs)| lhs != rhs)
        .count() as u64
}

/// Barrier backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarrierBackend {
    /// fsync/fdatasync-based barriers.
    Syscall,
    /// io_uring-based barriers.
    IoUring,
}

/// Backend resolution inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarrierBackendConfig {
    /// Request io_uring backend.
    pub io_uring_requested: bool,
    /// io_uring supported on this host.
    pub io_uring_supported: bool,
    /// io_uring backend implementation is available in this build.
    pub io_uring_backend_available: bool,
    /// Certified mode.
    pub certified: bool,
}

/// Resolve backend with fail-closed certified behavior.
pub fn resolve_barrier_backend(config: BarrierBackendConfig) -> Result<BarrierBackend> {
    let backend = if config.io_uring_requested {
        if !config.io_uring_backend_available {
            if config.certified {
                return Err(DcqError::FailClosed(
                    "io_uring backend requested but unavailable in this build",
                ));
            }
            BarrierBackend::Syscall
        } else if !config.io_uring_supported {
            if config.certified {
                return Err(DcqError::FailClosed(
                    "io_uring requested but unsupported in certified mode",
                ));
            }
            BarrierBackend::Syscall
        } else {
            BarrierBackend::IoUring
        }
    } else {
        BarrierBackend::Syscall
    };
    if config.certified {
        enforce_certified_backend_lock(backend)?;
    }
    Ok(backend)
}

/// Validate dedicated-thread durability/checksum execution contract.
pub fn validate_barrier_thread_contract(
    barrier_on_dedicated_thread: bool,
    checksum_on_dedicated_thread: bool,
    durability_io_on_async_runtime: bool,
) -> Result<()> {
    if !barrier_on_dedicated_thread {
        return Err(DcqError::FailClosed(
            "durability barriers must execute on a dedicated thread",
        ));
    }
    if !checksum_on_dedicated_thread {
        return Err(DcqError::FailClosed(
            "checksum execution must run on the dedicated barrier/checksum thread",
        ));
    }
    if durability_io_on_async_runtime {
        return Err(DcqError::FailClosed(
            "durability I/O must not execute on async runtime worker threads",
        ));
    }
    Ok(())
}

/// Runtime inputs for mmap-write durability policy validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmapWritePolicyInput {
    /// Whether `msync` was used for durability.
    pub msync_used: bool,
    /// Whether durability boundary is `fdatasync`/`fsync` only.
    pub durability_boundary_is_sync_only: bool,
    /// Whether a committed mapping fault (`SIGBUS` / `EXCEPTION_IN_PAGE_ERROR`)
    /// was observed touching DCQ mappings.
    pub committed_mapping_fault_observed: bool,
}

/// Validate mandatory mmap-write policy.
pub fn validate_mmap_write_policy(input: MmapWritePolicyInput) -> Result<()> {
    if input.msync_used {
        return Err(DcqError::FailClosed(
            "msync must not be used as durability boundary for DCQ",
        ));
    }
    if !input.durability_boundary_is_sync_only {
        return Err(DcqError::FailClosed(
            "durability boundary must be fdatasync/fsync only",
        ));
    }
    if input.committed_mapping_fault_observed {
        return Err(DcqError::HardStop(
            "committed mapping fault requires immediate hard-stop",
        ));
    }
    Ok(())
}

/// Validate proactive writeback invariants for barrier issuance.
pub fn validate_writeback_invariants(
    committed_end_bytes_target: u64,
    writeback_completed_end: u64,
    writeback_range_start: u64,
) -> Result<()> {
    validate_barrier_writeback_range(committed_end_bytes_target, writeback_range_start)?;
    if writeback_completed_end < committed_end_bytes_target {
        return Err(DcqError::HardStop(
            "writeback_completed_end below committed_end_bytes_target before durability fence",
        ));
    }
    Ok(())
}

fn validate_barrier_writeback_range(
    committed_end_bytes_target: u64,
    writeback_range_start: u64,
) -> Result<()> {
    if committed_end_bytes_target < DATA_START as u64 {
        return Err(DcqError::HardStop(
            "barrier committed_end_bytes_target must be >= DATA_START",
        ));
    }
    if writeback_range_start > SEGMENT_HEADER_BYTES as u64 {
        return Err(DcqError::FailClosed(
            "proactive writeback hints must include CommitMarker pages",
        ));
    }
    Ok(())
}
