//! Durability barrier backend and ledger primitives.

#[cfg(target_os = "linux")]
mod device_epoch;
#[cfg(target_os = "linux")]
mod device_registration;
#[cfg(target_os = "linux")]
pub(crate) mod write_deadline;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use device_registration::allocate_above_observed_floor;
#[cfg(target_os = "linux")]
pub(crate) use device_registration::{
    allocate_with_retention_floor, mapped_write_clock, verify_recycle_unselected,
};
#[cfg(target_os = "linux")]
mod device_worker;
#[cfg(target_os = "linux")]
pub use device_registration::{
    LinuxAllocationFloor, LinuxAppenderSegment, LinuxBarrierCommitObservation, LinuxBarrierDevice,
    LinuxPartitionBarrier, LinuxPartitionBarrierObserver, LinuxPendingAllocation,
    LinuxRetentionPopulation,
};

/// Persist a DCQ metadata file or directory through its registered device worker.
pub fn sync_storage_metadata(file: &File, path: &Path, full: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    if device_registration::metadata_if_registered(file, path, full)? {
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = path;
    if full {
        file.sync_all()?;
    } else {
        file.sync_data()?;
    }
    Ok(())
}

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{fence, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(target_os = "linux")]
use std::mem::size_of;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::checkpoint::{
    snapshot_tailer_checkpoint_snapshot_bytes_with_required_tailer_ids,
    validate_marker_checkpoint_snapshot,
    validate_marker_checkpoint_snapshot_with_required_tailer_ids, CheckpointSnapshotEncoding,
    REQUIRED_TAILER_IDS_V1,
};
use crate::constants::{
    COMMIT_MARKER_CRC32C_OFFSET, COMMIT_MARKER_HEADER_LEN, COMMIT_MARKER_SLOT_BYTES, DATA_START,
    DCQ_U64_UNDEF, DCS_COMMIT_MARKER_ENTRY_BYTES, DCS_COMMIT_MARKER_MAGIC,
    DCS_COMMIT_MARKER_VERSION, SEGMENT_HEADER_BYTES,
};
use crate::crc32c::crc32c_of;
use crate::error::{DcqError, Result};
use crate::identity::{validate_lineage_profile_identifier, validate_node_id, validate_subject};
use crate::layout::CommitMarker;
use crate::lifecycle::read_segment_header;
use crate::marker::{
    validate_marker_pages_dirtied, verify_marker_read_only_enforced, CommitMarkerPin,
};

#[cfg(target_os = "linux")]
const IO_URING_BARRIER_QUEUE_DEPTH: u32 = 8;
#[cfg(target_os = "linux")]
const IO_URING_SQPOLL_IDLE_MS: u32 = 2_000;
#[cfg(target_os = "linux")]
const IO_URING_SQPOLL_CPU: u32 = 0;
#[cfg(target_os = "linux")]
const IO_URING_FIXED_FILE_SLOT: u32 = 0;
#[cfg(target_os = "linux")]
const IO_URING_CQE_POLL_TIMEOUT: Duration = Duration::from_millis(250);

#[cfg(target_os = "linux")]
const IO_URING_UDATA_SFR_WRITE: u64 = 0xDC0B_AA10;
#[cfg(target_os = "linux")]
const IO_URING_UDATA_SFR_WAIT: u64 = 0xDC0B_AA11;
#[cfg(target_os = "linux")]
const IO_URING_UDATA_FSYNC: u64 = 0xDC0B_AA12;
const COMMIT_MARKER_REGION_BYTES: usize = COMMIT_MARKER_SLOT_BYTES * 2;
const DCS_MAX_CHECKPOINT_SNAPSHOT_BYTES: usize =
    COMMIT_MARKER_SLOT_BYTES - COMMIT_MARKER_HEADER_LEN as usize;
pub(crate) const PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES: usize =
    DCS_COMMIT_MARKER_ENTRY_BYTES as usize * 2;
const BARRIER_HARD_STOP_SEGMENT_CLOSE: &str = "barrier lane segment file close failed";
const RUNTIME_DURABILITY_TIMING_ENV: &str = "DCQ_RUNTIME_DURABILITY_TIMING";
const RUNTIME_BARRIER_WAIT_AFTER_MODE_ENV: &str = "DCQ_RUNTIME_BARRIER_WAIT_AFTER_MODE";

static RUNTIME_DURABILITY_TIMING_ENABLED: OnceLock<bool> = OnceLock::new();
static RUNTIME_DURABILITY_TIMING_OVERRIDE: AtomicU8 = AtomicU8::new(0);
static RUNTIME_BARRIER_WAIT_AFTER_MODE: OnceLock<BarrierWaitAfterMode> = OnceLock::new();

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

pub(crate) fn runtime_durability_timing_enabled() -> bool {
    match RUNTIME_DURABILITY_TIMING_OVERRIDE.load(Ordering::Acquire) {
        1 => return false,
        2 => return true,
        _ => {}
    }
    *RUNTIME_DURABILITY_TIMING_ENABLED
        .get_or_init(|| env_flag_enabled(RUNTIME_DURABILITY_TIMING_ENV))
}

/// Overrides runtime durability timing for diagnostic harnesses.
///
/// Certified startup still observes the effective timing flag and rejects
/// claim-bearing append paths when timing is enabled.
pub fn set_runtime_durability_timing_override_for_diagnostics(enabled: Option<bool>) {
    let value = match enabled {
        Some(false) => 1,
        Some(true) => 2,
        None => 0,
    };
    RUNTIME_DURABILITY_TIMING_OVERRIDE.store(value, Ordering::Release);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BarrierWaitAfterMode {
    Baseline,
    Incremental,
    Conveyor,
    ConveyorFailClosed,
    ZeroLagSkip,
    FenceIsolatedConveyor,
    PreconditionedSingleFlight,
}

impl BarrierWaitAfterMode {
    const fn code(self) -> u64 {
        match self {
            Self::Baseline => 0,
            Self::Incremental => 1,
            Self::Conveyor => 2,
            Self::ConveyorFailClosed => 3,
            Self::ZeroLagSkip => 4,
            Self::FenceIsolatedConveyor => 5,
            Self::PreconditionedSingleFlight => 6,
        }
    }

    fn from_env_value(value: Option<&str>) -> Self {
        match value {
            Some("baseline") | Some("cumulative") => Self::Baseline,
            Some("incremental") | Some("verified_minimal") => Self::Incremental,
            Some("conveyor") | Some("writeback_conveyor") => Self::Conveyor,
            Some("conveyor_isolate_scope_hard_stop")
            | Some("writeback_conveyor_isolate_scope_hard_stop")
            | Some("conveyor_fail_closed")
            | Some("writeback_conveyor_fail_closed") => Self::ConveyorFailClosed,
            Some("fence_isolated_conveyor")
            | Some("fence-isolated-conveyor")
            | Some("writeback_fence_isolated_conveyor") => Self::FenceIsolatedConveyor,
            Some("preconditioned_single_flight")
            | Some("preconditioned-single-flight")
            | Some("single_flight")
            | Some("single-flight")
            | Some("writeback_preconditioned_single_flight") => Self::PreconditionedSingleFlight,
            Some("zero_lag_skip") | Some("zero-lag-skip") | Some("zero_lag") => Self::ZeroLagSkip,
            Some(_) => Self::Baseline,
            None => Self::Incremental,
        }
    }
}

fn runtime_barrier_wait_after_mode() -> BarrierWaitAfterMode {
    *RUNTIME_BARRIER_WAIT_AFTER_MODE.get_or_init(|| {
        let value = std::env::var(RUNTIME_BARRIER_WAIT_AFTER_MODE_ENV).ok();
        BarrierWaitAfterMode::from_env_value(value.as_deref())
    })
}

pub(crate) fn runtime_barrier_writeback_conveyor_enabled() -> bool {
    matches!(
        runtime_barrier_wait_after_mode(),
        BarrierWaitAfterMode::Conveyor
            | BarrierWaitAfterMode::ConveyorFailClosed
            | BarrierWaitAfterMode::FenceIsolatedConveyor
            | BarrierWaitAfterMode::PreconditionedSingleFlight
    )
}

pub(crate) fn runtime_barrier_fence_isolation_enabled() -> bool {
    matches!(
        runtime_barrier_wait_after_mode(),
        BarrierWaitAfterMode::FenceIsolatedConveyor
    )
}

pub(crate) fn runtime_barrier_preconditioned_single_flight_enabled() -> bool {
    matches!(
        runtime_barrier_wait_after_mode(),
        BarrierWaitAfterMode::PreconditionedSingleFlight
    )
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BarrierSubmissionWindow {
    pub(crate) submitted: Instant,
    pub(crate) deadline: Option<Instant>,
    #[cfg(target_os = "linux")]
    pub(crate) writes: Option<write_deadline::WriteWindow>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RuntimeTimingStart(Option<Instant>);

impl RuntimeTimingStart {
    #[inline(always)]
    pub(crate) const fn disabled() -> Self {
        Self(None)
    }

    #[inline(always)]
    pub(crate) fn capture_if(enabled: bool) -> Self {
        if enabled {
            Self(Some(Instant::now()))
        } else {
            Self::disabled()
        }
    }

    #[inline(always)]
    pub(crate) fn capture() -> Self {
        Self::capture_if(runtime_durability_timing_enabled())
    }

    #[inline(always)]
    pub(crate) fn capture_always() -> Self {
        Self(Some(Instant::now()))
    }

    #[inline(always)]
    pub(crate) fn is_enabled(self) -> bool {
        self.0.is_some()
    }

    /// Close one timed interval and start the next at the same instant.
    #[inline(always)]
    pub(crate) fn restart_ns(&mut self) -> u64 {
        let Some(start) = self.0.as_mut() else {
            return 0;
        };
        let now = Instant::now();
        let previous = std::mem::replace(start, now);
        now.saturating_duration_since(previous)
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64
    }

    #[inline(always)]
    pub(crate) fn elapsed_ns(self) -> u64 {
        self.0
            .map(|start| start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    }

    #[inline(always)]
    pub(crate) fn duration_until_ns(self, end: Self) -> u64 {
        match (self.0, end.0) {
            (Some(start), Some(end)) => end
                .saturating_duration_since(start)
                .as_nanos()
                .min(u128::from(u64::MAX)) as u64,
            _ => 0,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_instant(start: Instant) -> Self {
        Self(Some(start))
    }

    pub(crate) fn deadline_after_ns(self, budget: u64) -> Option<Instant> {
        self.0?.checked_add(Duration::from_nanos(budget))
    }

    pub(crate) fn instant_or_now(self) -> Instant {
        self.0.unwrap_or_else(Instant::now)
    }

    #[cfg(test)]
    pub(crate) fn capture_offset_ago(offset: Duration) -> Self {
        Self(Some(
            Instant::now()
                .checked_sub(offset)
                .unwrap_or_else(Instant::now),
        ))
    }
}

fn elapsed_ns(start: RuntimeTimingStart) -> u64 {
    start.elapsed_ns()
}

#[cfg(target_os = "linux")]
thread_local! {
    static IO_URING_BARRIER_REGISTRY: RefCell<HashMap<PathBuf, IoUringBarrierState>> =
        RefCell::new(HashMap::new());
}
thread_local! {
    static COMMIT_MARKER_DIRTY_SELF_TEST_DONE: RefCell<HashSet<SegmentGenerationKey>> =
        RefCell::new(HashSet::new());
}
static WRITEBACK_COMPLETED_END_REGISTRY: OnceLock<Mutex<HashMap<SegmentGenerationKey, u64>>> =
    OnceLock::new();
#[cfg(target_os = "linux")]
static BARRIER_LANE_WRITEBACK_COMPLETED_END_REGISTRY: OnceLock<
    Mutex<HashMap<SegmentGenerationKey, u64>>,
> = OnceLock::new();
#[cfg(target_os = "linux")]
static BARRIER_FENCE_INFLIGHT_REGISTRY: OnceLock<Mutex<HashMap<SegmentGenerationKey, u64>>> =
    OnceLock::new();
static WRITEBACK_FENCE_OVERLAP_CALLS: AtomicU64 = AtomicU64::new(0);
static WRITEBACK_FENCE_OVERLAP_BYTES: AtomicU64 = AtomicU64::new(0);
static WRITEBACK_FENCE_OVERLAP_TOTAL_NS: AtomicU64 = AtomicU64::new(0);
static WRITEBACK_FENCE_OVERLAP_MAX_NS: AtomicU64 = AtomicU64::new(0);
static WRITEBACK_FENCE_INFLIGHT_WAITS: AtomicU64 = AtomicU64::new(0);
static WRITEBACK_FENCE_INFLIGHT_WAIT_TOTAL_NS: AtomicU64 = AtomicU64::new(0);
static WRITEBACK_FENCE_INFLIGHT_WAIT_MAX_NS: AtomicU64 = AtomicU64::new(0);
static SEGMENT_HEADER_DIRTY_REGISTRY: OnceLock<Mutex<HashSet<SegmentGenerationKey>>> =
    OnceLock::new();
static INCIDENT_LEDGER_APPEND_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> =
    OnceLock::new();
static CERTIFIED_BARRIER_BACKEND_LOCK: OnceLock<Option<BarrierBackend>> = OnceLock::new();
#[cfg(target_os = "linux")]
static IO_URING_SETUP_FLAGS_REGISTRY: OnceLock<
    Mutex<HashMap<PathBuf, IoUringSetupFlagsObservation>>,
> = OnceLock::new();
static PREPARED_BARRIER_PHASE_EPOCH: OnceLock<Instant> = OnceLock::new();

#[cfg(target_os = "linux")]
const IO_URING_REQUIRED_SETUP_FLAGS: u32 = linux_raw_sys::io_uring::IORING_SETUP_SQPOLL
    | linux_raw_sys::io_uring::IORING_SETUP_SINGLE_ISSUER
    | linux_raw_sys::io_uring::IORING_SETUP_COOP_TASKRUN
    | linux_raw_sys::io_uring::IORING_SETUP_SQ_AFF;
#[cfg(target_os = "linux")]
const IO_URING_OPTIONAL_SETUP_FLAGS: u32 = linux_raw_sys::io_uring::IORING_SETUP_DEFER_TASKRUN;

/// No active prepared barrier phase is running on the worker.
pub const PREPARED_BARRIER_PHASE_IDLE: u64 = 0;
/// The worker is validating preconditions before CommitMarker publication.
pub const PREPARED_BARRIER_PHASE_MARKER_PRECONDITION: u64 = 1;
/// The worker is writing the CommitMarker slot.
pub const PREPARED_BARRIER_PHASE_MARKER_WRITE: u64 = 2;
/// The worker is preparing or waiting for writeback before the durability fence.
pub const PREPARED_BARRIER_PHASE_WRITEBACK_WAIT: u64 = 3;
/// The worker is inside the configured durability fence.
pub const PREPARED_BARRIER_PHASE_DURABILITY_FENCE: u64 = 4;
/// The worker is publishing committed progress after the durability fence.
pub const PREPARED_BARRIER_PHASE_PROGRESS_PUBLISH: u64 = 5;
/// The worker is publishing a barrier completion to the completion ring.
pub const PREPARED_BARRIER_PHASE_COMPLETION_PUBLISH: u64 = 6;
/// The worker observed a barrier failure and is fail-closed.
pub const PREPARED_BARRIER_PHASE_FAILED: u64 = 7;

/// Return the stable diagnostic label for a prepared barrier phase code.
pub fn prepared_barrier_phase_label(code: u64) -> &'static str {
    match code {
        PREPARED_BARRIER_PHASE_IDLE => "idle",
        PREPARED_BARRIER_PHASE_MARKER_PRECONDITION => "marker_precondition",
        PREPARED_BARRIER_PHASE_MARKER_WRITE => "marker_write",
        PREPARED_BARRIER_PHASE_WRITEBACK_WAIT => "writeback_wait",
        PREPARED_BARRIER_PHASE_DURABILITY_FENCE => "durability_fence",
        PREPARED_BARRIER_PHASE_PROGRESS_PUBLISH => "progress_publish",
        PREPARED_BARRIER_PHASE_COMPLETION_PUBLISH => "completion_publish",
        PREPARED_BARRIER_PHASE_FAILED => "failed",
        _ => "unknown",
    }
}

fn prepared_barrier_phase_elapsed_ns() -> u64 {
    PREPARED_BARRIER_PHASE_EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_nanos()
        .min(u128::from(u64::MAX)) as u64
}

/// Diagnostic-only snapshot of the runtime barrier worker's current phase.
///
/// This is not a durability cursor, replay proof, ACK proof, or retention
/// authority. It exists only to attribute submitted-but-not-completed raw
/// barrier stalls when runtime durability timing diagnostics are enabled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreparedBarrierInFlightSnapshot {
    /// Whether runtime durability timing diagnostics were enabled for this worker.
    pub enabled: bool,
    /// Whether the worker was sampled inside a non-idle phase.
    pub active: bool,
    /// Whether the seqlock-style read observed one coherent phase publication.
    pub stable: bool,
    /// Stable numeric phase code.
    pub phase_code: u64,
    /// Phase start time in nanoseconds since a process-local diagnostic epoch.
    pub phase_started_elapsed_ns: u64,
    /// Best-effort age of the currently sampled phase.
    pub phase_age_ns: u64,
    /// First commit group covered by the sampled phase.
    pub target_group_start_id: u64,
    /// Last commit group covered by the sampled phase.
    pub target_group_end_id: u64,
    /// Committed-end byte target covered by the sampled phase.
    pub committed_end_bytes_target: u64,
    /// Seqlock-style publication sequence observed by the reader.
    pub sequence: u64,
}

pub(crate) struct PreparedBarrierPhaseState {
    #[cfg(test)]
    pub(crate) first_fence: std::sync::OnceLock<(
        crossbeam_channel::Sender<u64>,
        crossbeam_channel::Receiver<()>,
    )>,
    #[cfg(target_os = "linux")]
    pub(crate) worker_tid: std::sync::OnceLock<u32>,
    enabled: bool,
    sequence: AtomicU64,
    phase_code: AtomicU64,
    phase_started_elapsed_ns: AtomicU64,
    target_group_start_id: AtomicU64,
    target_group_end_id: AtomicU64,
    committed_end_bytes_target: AtomicU64,
}

impl PreparedBarrierPhaseState {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            #[cfg(test)]
            first_fence: std::sync::OnceLock::new(),
            enabled,
            sequence: AtomicU64::new(0),
            #[cfg(target_os = "linux")]
            worker_tid: std::sync::OnceLock::new(),
            phase_code: AtomicU64::new(PREPARED_BARRIER_PHASE_IDLE),
            phase_started_elapsed_ns: AtomicU64::new(0),
            target_group_start_id: AtomicU64::new(0),
            target_group_end_id: AtomicU64::new(0),
            committed_end_bytes_target: AtomicU64::new(0),
        }
    }

    #[inline(always)]
    pub(crate) fn enter(
        &self,
        phase_code: u64,
        target_group_start_id: u64,
        target_group_end_id: u64,
        committed_end_bytes_target: u64,
    ) {
        #[cfg(test)]
        if phase_code == PREPARED_BARRIER_PHASE_DURABILITY_FENCE && target_group_start_id == 1 {
            if let Some((entered, resume)) = self.first_fence.get() {
                entered
                    .try_send(target_group_end_id)
                    .expect("report first fence");
                resume
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("release first fence");
            }
        }
        if !self.enabled {
            return;
        }
        let odd_sequence = self.sequence.load(Ordering::SeqCst).wrapping_add(1) | 1;
        self.sequence.store(odd_sequence, Ordering::SeqCst);
        self.target_group_start_id
            .store(target_group_start_id, Ordering::SeqCst);
        self.target_group_end_id
            .store(target_group_end_id, Ordering::SeqCst);
        self.committed_end_bytes_target
            .store(committed_end_bytes_target, Ordering::SeqCst);
        self.phase_started_elapsed_ns
            .store(prepared_barrier_phase_elapsed_ns(), Ordering::SeqCst);
        self.phase_code.store(phase_code, Ordering::SeqCst);
        self.sequence
            .store(odd_sequence.wrapping_add(1), Ordering::SeqCst);
    }

    #[inline(always)]
    pub(crate) fn idle(&self) {
        self.enter(PREPARED_BARRIER_PHASE_IDLE, 0, 0, 0);
    }

    pub(crate) fn snapshot(&self) -> PreparedBarrierInFlightSnapshot {
        if !self.enabled {
            return PreparedBarrierInFlightSnapshot {
                enabled: false,
                stable: true,
                ..PreparedBarrierInFlightSnapshot::default()
            };
        }
        let sequence_before = self.sequence.load(Ordering::SeqCst);
        let phase_code = self.phase_code.load(Ordering::SeqCst);
        let phase_started_elapsed_ns = self.phase_started_elapsed_ns.load(Ordering::SeqCst);
        let target_group_start_id = self.target_group_start_id.load(Ordering::SeqCst);
        let target_group_end_id = self.target_group_end_id.load(Ordering::SeqCst);
        let committed_end_bytes_target = self.committed_end_bytes_target.load(Ordering::SeqCst);
        let sequence_after = self.sequence.load(Ordering::SeqCst);
        let stable = (sequence_before & 1) == 0 && sequence_before == sequence_after;
        let active = stable && phase_code != PREPARED_BARRIER_PHASE_IDLE;
        let phase_age_ns = if active {
            prepared_barrier_phase_elapsed_ns().saturating_sub(phase_started_elapsed_ns)
        } else {
            0
        };
        PreparedBarrierInFlightSnapshot {
            enabled: true,
            active,
            stable,
            phase_code,
            phase_started_elapsed_ns,
            phase_age_ns,
            target_group_start_id,
            target_group_end_id,
            committed_end_bytes_target,
            sequence: sequence_after,
        }
    }
}

include!("barrier/io_uring_setup_and_backend.rs");

include!("barrier/progress_and_writeback_overlap.rs");

include!("barrier/writeback_wait_after.rs");

include!("barrier/apply_prepared_barrier.rs");

include!("barrier/durability_fence.rs");

include!("barrier/linux_writeback_and_uring.rs");

include!("barrier/incident_ledger.rs");

include!("barrier/tests.rs");
