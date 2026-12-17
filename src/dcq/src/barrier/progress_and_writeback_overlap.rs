/// Shared committed-boundary state for append/publisher lanes.
#[derive(Debug, Default)]
pub struct CommitProgress {
    version: AtomicU64,
    committed_group_id: AtomicU64,
    committed_end_bytes: AtomicU64,
}

impl CommitProgress {
    /// Create with initial values.
    pub const fn new(committed_group_id: u64, committed_end_bytes: u64) -> Self {
        Self {
            version: AtomicU64::new(0),
            committed_group_id: AtomicU64::new(committed_group_id),
            committed_end_bytes: AtomicU64::new(committed_end_bytes),
        }
    }

    /// Publish updated committed state with a coherent pair snapshot contract.
    ///
    /// This uses a sequence counter to ensure readers never observe a mixed
    /// `(group_id, end_bytes)` pair from two different publications.
    pub fn publish_release(&self, committed_group_id: u64, committed_end_bytes: u64) {
        let _ = self.version.fetch_add(1, Ordering::Relaxed);
        fence(Ordering::Release);
        self.committed_end_bytes
            .store(committed_end_bytes, Ordering::Relaxed);
        self.committed_group_id
            .store(committed_group_id, Ordering::Relaxed);
        fence(Ordering::Release);
        let _ = self.version.fetch_add(1, Ordering::Release);
    }

    /// Acquire-load a coherent `(group_id, end_bytes)` snapshot.
    pub fn snapshot_acquire(&self) -> (u64, u64) {
        loop {
            let before = self.version.load(Ordering::Acquire);
            if (before & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let end = self.committed_end_bytes.load(Ordering::Relaxed);
            let group = self.committed_group_id.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let after = self.version.load(Ordering::Acquire);
            if before == after {
                return (group, end);
            }
            std::hint::spin_loop();
        }
    }

    /// Try to acquire a coherent `(group_id, end_bytes)` snapshot without
    /// spinning. Hot-path polling hints should skip a cycle instead of burning
    /// capture-lane time when a publisher is mid-update or preempted.
    pub fn try_snapshot_acquire(&self) -> Option<(u64, u64)> {
        self.try_snapshot_acquire_bounded(0)
    }

    /// Try to acquire a coherent `(group_id, end_bytes)` snapshot with a fixed
    /// retry ceiling. This preserves the seqlock coherence contract without
    /// allowing a preempted writer to trap a latency-sensitive reader.
    pub fn try_snapshot_acquire_bounded(&self, max_spins: u32) -> Option<(u64, u64)> {
        let mut spins = 0;
        loop {
            let before = self.version.load(Ordering::Acquire);
            if (before & 1) == 0 {
                let end = self.committed_end_bytes.load(Ordering::Relaxed);
                let group = self.committed_group_id.load(Ordering::Relaxed);
                fence(Ordering::Acquire);
                let after = self.version.load(Ordering::Acquire);
                if before == after {
                    return Some((group, end));
                }
            }
            if spins >= max_spins {
                return None;
            }
            spins += 1;
            std::hint::spin_loop();
        }
    }
}

/// Barrier operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarrierOperation {
    /// Commit marker to write.
    pub marker: CommitMarker,
    /// Barrier backend selected at startup.
    pub backend: BarrierBackend,
}

impl BarrierOperation {
    /// Construct a barrier operation for one marker/backend pair.
    pub const fn new(marker: CommitMarker, backend: BarrierBackend) -> Self {
        Self { marker, backend }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PreparedBarrierOperation {
    pub(crate) committed_group_id: u64,
    pub(crate) committed_end_bytes: u64,
    pub(crate) committed_candidate_seq: u64,
    pub(crate) committed_replay_seq_next: u64,
    pub(crate) last_unit_crc32c: u32,
    pub(crate) checkpoint_snapshot: [u8; PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES],
    pub(crate) backend: BarrierBackend,
}

impl PreparedBarrierOperation {
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn new(
        committed_group_id: u64,
        committed_end_bytes: u64,
        committed_candidate_seq: u64,
        committed_replay_seq_next: u64,
        last_unit_crc32c: u32,
        checkpoint_snapshot: [u8; PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES],
        backend: BarrierBackend,
    ) -> Self {
        Self {
            committed_group_id,
            committed_end_bytes,
            committed_candidate_seq,
            committed_replay_seq_next,
            last_unit_crc32c,
            checkpoint_snapshot,
            backend,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlushSequenceState {
    Init,
    WritebackPrepared,
    DurabilityFenced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BarrierFlushSequence {
    state: FlushSequenceState,
}

impl BarrierFlushSequence {
    const fn new() -> Self {
        Self {
            state: FlushSequenceState::Init,
        }
    }

    fn mark_writeback_prepared(&mut self) -> Result<()> {
        if self.state != FlushSequenceState::Init {
            return Err(DcqError::HardStop(
                "barrier flush-sequence violation: writeback phase is out of order",
            ));
        }
        self.state = FlushSequenceState::WritebackPrepared;
        Ok(())
    }

    fn mark_durability_fenced(&mut self) -> Result<()> {
        if self.state != FlushSequenceState::WritebackPrepared {
            return Err(DcqError::HardStop(
                "barrier flush-sequence violation: durability fence issued before writeback phase",
            ));
        }
        self.state = FlushSequenceState::DurabilityFenced;
        Ok(())
    }

    fn ensure_complete(self) -> Result<()> {
        if self.state != FlushSequenceState::DurabilityFenced {
            return Err(DcqError::HardStop(
                "barrier flush-sequence violation: durability fence phase missing",
            ));
        }
        Ok(())
    }
}

/// Record the observed writeback completed-end cursor for one segment.
///
/// This is a barrier-lane/runtime gate input used to enforce the mandatory
/// two-phase barrier invariant before durability fencing.
pub fn record_writeback_completed_end(segment_path: &Path, completed_end_bytes: u64) -> Result<()> {
    record_writeback_completed_end_with_publish(segment_path, completed_end_bytes, || {})
}

/// Record writeback completion and publish a caller-local readiness cursor while
/// the registry update is still protected by the registry mutex.
///
/// This lets the runtime appender use its worker-owned atomic completed cursor
/// on the FQ -> raw-durable polling path without a registry mutex fallback. If
/// that atomic readiness lets a barrier request reach the barrier worker before
/// this function returns, the worker must still acquire this same registry mutex
/// before enforcing the durability-fence precondition, so it cannot observe an
/// atomic-ready target without the corresponding registry cursor.
pub(crate) fn record_writeback_completed_end_with_publish(
    segment_path: &Path,
    completed_end_bytes: u64,
    publish_completed: impl FnOnce(),
) -> Result<()> {
    if completed_end_bytes < DATA_START as u64 {
        return Err(DcqError::HardStop(
            "writeback_completed_end must be >= DATA_START",
        ));
    }
    let (key, capacity_bytes) =
        segment_generation_key(segment_path).map_err(map_writeback_key_error)?;
    if completed_end_bytes > capacity_bytes {
        return Err(DcqError::HardStop(
            "writeback_completed_end exceeds segment capacity",
        ));
    }
    let mut guard = writeback_completed_end_registry()
        .lock()
        .map_err(|_| DcqError::FailClosed("writeback registry mutex poisoned"))?;
    if let Some(previous) = guard.get(&key) {
        if completed_end_bytes < *previous {
            return Err(DcqError::HardStop(
                "writeback_completed_end must be monotonic per segment generation",
            ));
        }
    }
    guard.insert(key, completed_end_bytes);
    publish_completed();
    Ok(())
}

/// Return true once proactive writeback has completed through the requested
/// committed boundary for this segment generation.
pub(crate) fn writeback_completed_end_covers(
    segment_path: &Path,
    committed_end_bytes_target: u64,
) -> Result<bool> {
    let (key, _capacity_bytes) =
        segment_generation_key(segment_path).map_err(map_writeback_key_error)?;
    Ok(observed_writeback_completed_end_or_initial(&key)? >= committed_end_bytes_target)
}

/// Best-effort global counters for advisory writeback overlapping active
/// durability fences on the same segment generation.
///
/// These counters are diagnostic only. They do not define committed progress,
/// which remains CommitMarker plus durability fence plus ordered completion.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct RuntimeBarrierWritebackFenceOverlapSnapshot {
    /// Count of proactive writeback calls that started while a fence was active.
    pub writeback_fence_overlap_calls: u64,
    /// Bytes submitted by proactive writeback calls that overlapped a fence.
    pub writeback_fence_overlap_bytes: u64,
    /// Total nanoseconds spent in overlapping proactive writeback calls.
    pub writeback_fence_overlap_ns: u64,
    /// Maximum nanoseconds spent in one overlapping proactive writeback call.
    pub writeback_fence_overlap_max_ns: u64,
    /// Count of writeback worker waits caused by fence-isolated diagnostic mode.
    pub fence_inflight_waits: u64,
    /// Total nanoseconds waiting for fence idle in diagnostic mode.
    pub fence_inflight_wait_ns: u64,
    /// Maximum nanoseconds waiting for fence idle in diagnostic mode.
    pub fence_inflight_wait_max_ns: u64,
}

/// Snapshot writeback/fence overlap diagnostics for benchmark reports.
pub fn snapshot_runtime_barrier_writeback_fence_overlap(
) -> RuntimeBarrierWritebackFenceOverlapSnapshot {
    RuntimeBarrierWritebackFenceOverlapSnapshot {
        writeback_fence_overlap_calls: WRITEBACK_FENCE_OVERLAP_CALLS.load(Ordering::Relaxed),
        writeback_fence_overlap_bytes: WRITEBACK_FENCE_OVERLAP_BYTES.load(Ordering::Relaxed),
        writeback_fence_overlap_ns: WRITEBACK_FENCE_OVERLAP_TOTAL_NS.load(Ordering::Relaxed),
        writeback_fence_overlap_max_ns: WRITEBACK_FENCE_OVERLAP_MAX_NS.load(Ordering::Relaxed),
        fence_inflight_waits: WRITEBACK_FENCE_INFLIGHT_WAITS.load(Ordering::Relaxed),
        fence_inflight_wait_ns: WRITEBACK_FENCE_INFLIGHT_WAIT_TOTAL_NS.load(Ordering::Relaxed),
        fence_inflight_wait_max_ns: WRITEBACK_FENCE_INFLIGHT_WAIT_MAX_NS.load(Ordering::Relaxed),
    }
}

#[cfg(target_os = "linux")]
pub(crate) struct RuntimeBarrierWritebackFenceOverlapGuard {
    started: RuntimeTimingStart,
    bytes: u64,
    active: bool,
}

#[cfg(target_os = "linux")]
impl Drop for RuntimeBarrierWritebackFenceOverlapGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let elapsed_ns = elapsed_ns(self.started);
        WRITEBACK_FENCE_OVERLAP_CALLS.fetch_add(1, Ordering::Relaxed);
        WRITEBACK_FENCE_OVERLAP_BYTES.fetch_add(self.bytes, Ordering::Relaxed);
        WRITEBACK_FENCE_OVERLAP_TOTAL_NS.fetch_add(elapsed_ns, Ordering::Relaxed);
        atomic_max(&WRITEBACK_FENCE_OVERLAP_MAX_NS, elapsed_ns);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn observe_writeback_fence_overlap(
    segment_path: &Path,
    start_bytes: u64,
    end_bytes: u64,
) -> Result<RuntimeBarrierWritebackFenceOverlapGuard> {
    let (segment_key, _capacity_bytes) =
        segment_generation_key(segment_path).map_err(map_writeback_key_error)?;
    Ok(RuntimeBarrierWritebackFenceOverlapGuard {
        started: RuntimeTimingStart::capture(),
        bytes: end_bytes.saturating_sub(start_bytes),
        active: barrier_fence_inflight_count(&segment_key)? > 0,
    })
}

#[cfg(target_os = "linux")]
fn barrier_fence_inflight_registry() -> &'static Mutex<HashMap<SegmentGenerationKey, u64>> {
    BARRIER_FENCE_INFLIGHT_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(target_os = "linux")]
struct BarrierFenceInflightGuard {
    segment_key: SegmentGenerationKey,
    active: bool,
}

#[cfg(target_os = "linux")]
impl Drop for BarrierFenceInflightGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let Ok(mut guard) = barrier_fence_inflight_registry().lock() else {
            return;
        };
        if let Some(count) = guard.get_mut(&self.segment_key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.segment_key);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn enter_barrier_fence_inflight(
    segment_key: &SegmentGenerationKey,
) -> Result<Option<BarrierFenceInflightGuard>> {
    if !runtime_barrier_fence_isolation_enabled() {
        return Ok(None);
    }
    let mut guard = barrier_fence_inflight_registry()
        .lock()
        .map_err(|_| DcqError::FailClosed("barrier fence-inflight registry mutex poisoned"))?;
    let count = guard.entry(segment_key.clone()).or_insert(0);
    *count = count.saturating_add(1);
    Ok(Some(BarrierFenceInflightGuard {
        segment_key: segment_key.clone(),
        active: true,
    }))
}

#[cfg(target_os = "linux")]
fn barrier_fence_inflight_count(segment_key: &SegmentGenerationKey) -> Result<u64> {
    let guard = barrier_fence_inflight_registry()
        .lock()
        .map_err(|_| DcqError::FailClosed("barrier fence-inflight registry mutex poisoned"))?;
    Ok(guard.get(segment_key).copied().unwrap_or(0))
}

#[cfg(target_os = "linux")]
pub(crate) fn wait_for_barrier_fence_idle_before_writeback(segment_path: &Path) -> Result<()> {
    if !runtime_barrier_fence_isolation_enabled() {
        return Ok(());
    }
    let (segment_key, _capacity_bytes) =
        segment_generation_key(segment_path).map_err(map_writeback_key_error)?;
    let started = Instant::now();
    let mut waited = false;
    loop {
        if barrier_fence_inflight_count(&segment_key)? == 0 {
            if waited {
                let elapsed_ns = started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
                WRITEBACK_FENCE_INFLIGHT_WAITS.fetch_add(1, Ordering::Relaxed);
                WRITEBACK_FENCE_INFLIGHT_WAIT_TOTAL_NS.fetch_add(elapsed_ns, Ordering::Relaxed);
                atomic_max(&WRITEBACK_FENCE_INFLIGHT_WAIT_MAX_NS, elapsed_ns);
            }
            return Ok(());
        }
        waited = true;
        if started.elapsed() > Duration::from_millis(250) {
            return Err(DcqError::HardStop(
                "writeback worker waited too long for durability fence isolation",
            ));
        }
        std::thread::yield_now();
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn wait_for_barrier_fence_idle_before_writeback(_segment_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn barrier_writeback_range_parts(
    committed_end_bytes_target: u64,
    writeback_range_start: u64,
) -> Result<(u64, u64)> {
    if committed_end_bytes_target < DATA_START as u64 {
        return Err(DcqError::HardStop(
            "barrier committed_end_bytes_target must be >= DATA_START",
        ));
    }
    if writeback_range_start > SEGMENT_HEADER_BYTES as u64 {
        return Err(DcqError::FailClosed(
            "barrier writeback range start must include CommitMarker pages",
        ));
    }
    let start = writeback_range_start;
    let end = committed_end_bytes_target.max(DATA_START as u64);
    let len = end.saturating_sub(start);
    Ok((start, len))
}

#[cfg(target_os = "linux")]
fn barrier_writeback_range(
    committed_end_bytes_target: u64,
    writeback_range_start: u64,
) -> Result<(u64, u32)> {
    let (start, len) =
        barrier_writeback_range_parts(committed_end_bytes_target, writeback_range_start)?;
    let len_u32 = u32::try_from(len)
        .map_err(|_| DcqError::HardStop("barrier writeback range exceeds u32"))?;
    Ok((start, len_u32))
}

/// No pre-fence writeback wait-after phase was issued for this barrier.
pub const BARRIER_WRITEBACK_WAIT_AFTER_REASON_NONE: u64 = 0;
/// The wait covered sealed DCS data bytes.
pub const BARRIER_WRITEBACK_WAIT_AFTER_REASON_SEALED_DATA: u64 = 1 << 0;
/// The wait covered CommitMarker slot pages.
pub const BARRIER_WRITEBACK_WAIT_AFTER_REASON_COMMIT_MARKER_PAGE: u64 = 1 << 1;
/// The wait covered the SegmentHeader page.
pub const BARRIER_WRITEBACK_WAIT_AFTER_REASON_SEGMENT_HEADER_PAGE: u64 = 1 << 2;
/// The wait was issued because the barrier lane had to catch up writeback coverage.
pub const BARRIER_WRITEBACK_WAIT_AFTER_REASON_CATCHUP: u64 = 1 << 3;
/// The wait was issued without a byte-specific coverage reason.
pub const BARRIER_WRITEBACK_WAIT_AFTER_REASON_UNCONDITIONAL: u64 = 1 << 4;
/// The wait used per-segment incremental catch-up rather than a cumulative
/// segment-start-to-target WAIT_AFTER range.
pub const BARRIER_WRITEBACK_WAIT_AFTER_REASON_INCREMENTAL: u64 = 1 << 5;
