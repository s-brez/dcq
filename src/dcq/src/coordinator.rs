//! In-process barrier coordination for data and metadata lanes.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

use crate::error::{DcqError, Result};

/// Barrier kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarrierKind {
    /// Data durability barrier.
    Data,
    /// Metadata durability barrier.
    Metadata,
}

/// One queued barrier request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarrierRequest {
    /// Request kind.
    pub kind: BarrierKind,
    /// Target path.
    pub path: PathBuf,
    /// Barrier start deadline (monotonic ns). `0` disables deadline checks.
    pub deadline_ns: u64,
    /// Monotonic request sequence used for deterministic tie-breaks.
    pub request_seq: u64,
    /// Deterministic partition order key used for final tie-break.
    pub partition_order_key: u64,
}

impl BarrierRequest {
    /// Create a request with deterministic default ordering fields.
    pub fn new(kind: BarrierKind, path: impl Into<PathBuf>) -> Self {
        Self {
            kind,
            path: path.into(),
            deadline_ns: 0,
            request_seq: 0,
            partition_order_key: 0,
        }
    }
}

/// Explicit metadata-lane durability grant produced by the barrier coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataBarrierGrant {
    path: PathBuf,
    request_seq: u64,
}

impl MetadataBarrierGrant {
    /// Path this grant authorizes for metadata durability operations.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Monotonic request sequence of the underlying coordinator request.
    pub fn request_seq(&self) -> u64 {
        self.request_seq
    }
}

/// Validate that a metadata durability grant applies to `metadata_dir`.
pub fn validate_metadata_barrier_grant_path(
    grant: &MetadataBarrierGrant,
    metadata_dir: &Path,
) -> Result<()> {
    let granted = fs::canonicalize(grant.path()).unwrap_or_else(|_| grant.path().to_path_buf());
    let target = fs::canonicalize(metadata_dir).unwrap_or_else(|_| metadata_dir.to_path_buf());
    if granted != target {
        return Err(DcqError::FailClosed(
            "metadata durability path is not covered by coordinator grant",
        ));
    }
    Ok(())
}

/// Issue one standalone metadata grant for non-coordinated single-call flows.
pub fn standalone_metadata_barrier_grant(path: impl Into<PathBuf>) -> Result<MetadataBarrierGrant> {
    let mut coordinator = BarrierCoordinator::new();
    coordinator.submit(BarrierRequest::new(BarrierKind::Metadata, path));
    coordinator
        .pop_next_metadata_grant_at(0)?
        .ok_or(DcqError::FailClosed(
            "metadata barrier grant could not be issued",
        ))
}

/// In-process barrier coordinator.
#[derive(Debug)]
pub struct BarrierCoordinator {
    data_queue: BarrierRequestQueue,
    metadata_queue: BarrierRequestQueue,
    max_in_flight: usize,
    data_in_flight: usize,
    metadata_in_flight: usize,
}

impl BarrierCoordinator {
    /// Create a coordinator with v1 default limit (`max_in_flight=1`).
    pub fn new() -> Self {
        Self::with_max_in_flight(1).expect("non-zero in-flight limit")
    }

    /// Create a coordinator with explicit `max_in_flight` for data barriers.
    pub fn with_max_in_flight(max_in_flight: usize) -> Result<Self> {
        if max_in_flight == 0 {
            return Err(DcqError::InvalidFormat(
                "barrier_coordinator_max_in_flight",
                "must be >= 1",
            ));
        }
        Ok(Self {
            data_queue: BarrierRequestQueue::default(),
            metadata_queue: BarrierRequestQueue::default(),
            max_in_flight,
            data_in_flight: 0,
            metadata_in_flight: 0,
        })
    }

    /// Submit a barrier request.
    pub fn submit(&mut self, request: BarrierRequest) {
        match request.kind {
            BarrierKind::Data => self.data_queue.push(request),
            BarrierKind::Metadata => self.metadata_queue.push(request),
        }
    }

    /// Pop next request using deterministic queue policy.
    ///
    /// This compatibility method disables deadline checks. Runtime code should
    /// call [`Self::pop_next_at`] with a monotonic timestamp.
    pub fn pop_next(&mut self) -> Option<BarrierRequest> {
        self.pop_next_at(0).ok().flatten()
    }

    /// Pop next request at `now_ns` and enforce deadline-miss-at-start.
    ///
    /// Policy:
    /// - COMMIT/data requests are scheduled first.
    /// - Data queue uses EDF with deterministic tie-breaks:
    ///   `(deadline_ns, request_seq, partition_order_key)`.
    /// - Metadata is blocked while any data barrier is in flight.
    /// - Data barriers are bounded by `max_in_flight`; metadata allows one
    ///   in-flight barrier.
    pub fn pop_next_at(&mut self, now_ns: u64) -> Result<Option<BarrierRequest>> {
        if self.metadata_in_flight != 0 {
            return Ok(None);
        }
        if self.data_in_flight < self.max_in_flight {
            if let Some(request) = self.pop_best_data(now_ns)? {
                self.data_in_flight = self.data_in_flight.saturating_add(1);
                return Ok(Some(request));
            }
        }
        if !self.data_queue.is_empty() {
            return Ok(None);
        }
        if self.data_in_flight > 0 {
            return Ok(None);
        }
        if let Some(request) = self.pop_best_metadata(now_ns)? {
            self.metadata_in_flight = 1;
            return Ok(Some(request));
        }
        Ok(None)
    }

    /// Pop next request for the barrier lane (`DATA` only).
    ///
    /// The barrier lane is forbidden from executing auxiliary metadata
    /// barriers. If metadata is queued while no data barrier is eligible, this
    /// returns a fail-stop error to avoid silently violating durability-scope
    /// invariants.
    pub fn pop_next_data_lane_at(&mut self, now_ns: u64) -> Result<Option<BarrierRequest>> {
        if self.metadata_in_flight != 0 {
            return Ok(None);
        }
        if self.data_in_flight < self.max_in_flight {
            if let Some(request) = self.pop_best_data(now_ns)? {
                self.data_in_flight = self.data_in_flight.saturating_add(1);
                return Ok(Some(request));
            }
        }
        if !self.metadata_queue.is_empty() && self.data_in_flight == 0 {
            return Err(DcqError::HardStop(
                "barrier lane must not execute auxiliary metadata barriers",
            ));
        }
        Ok(None)
    }

    /// Pop next request for the metadata lane.
    ///
    /// Metadata barriers are served only when no data barriers are queued and no
    /// data barrier is currently in flight.
    pub fn pop_next_metadata_lane_at(&mut self, now_ns: u64) -> Result<Option<BarrierRequest>> {
        if !self.data_queue.is_empty() || self.data_in_flight > 0 || self.metadata_in_flight > 0 {
            return Ok(None);
        }
        if let Some(request) = self.pop_best_metadata(now_ns)? {
            self.metadata_in_flight = 1;
            return Ok(Some(request));
        }
        Ok(None)
    }

    /// Pop one metadata request and convert it into an explicit metadata grant.
    pub fn pop_next_metadata_grant_at(
        &mut self,
        now_ns: u64,
    ) -> Result<Option<MetadataBarrierGrant>> {
        let Some(request) = self.pop_next_metadata_lane_at(now_ns)? else {
            return Ok(None);
        };
        Ok(Some(MetadataBarrierGrant {
            path: request.path,
            request_seq: request.request_seq,
        }))
    }

    /// Mark one barrier request completed.
    pub fn complete(&mut self, kind: BarrierKind) {
        match kind {
            BarrierKind::Data => {
                self.data_in_flight = self.data_in_flight.saturating_sub(1);
            }
            BarrierKind::Metadata => {
                self.metadata_in_flight = self.metadata_in_flight.saturating_sub(1);
            }
        }
    }

    /// Return queue depths `(data, metadata)`.
    pub fn depths(&self) -> (usize, usize) {
        (self.data_queue.len(), self.metadata_queue.len())
    }

    /// Return in-flight depths `(data, metadata)`.
    pub fn in_flight(&self) -> (usize, usize) {
        (self.data_in_flight, self.metadata_in_flight)
    }

    fn pop_best_data(&mut self, now_ns: u64) -> Result<Option<BarrierRequest>> {
        Self::pop_best_from_queue(&mut self.data_queue, now_ns)
    }

    fn pop_best_metadata(&mut self, now_ns: u64) -> Result<Option<BarrierRequest>> {
        Self::pop_best_from_queue(&mut self.metadata_queue, now_ns)
    }

    fn pop_best_from_queue(
        queue: &mut BarrierRequestQueue,
        now_ns: u64,
    ) -> Result<Option<BarrierRequest>> {
        let Some(request) = queue.pop_best() else {
            return Ok(None);
        };
        if request.deadline_ns != 0 && now_ns > request.deadline_ns {
            return Err(DcqError::HardStop(
                "barrier coordinator deadline miss at start",
            ));
        }
        Ok(Some(request))
    }
}

impl Default for BarrierCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

fn compare_requests(left: &BarrierRequest, right: &BarrierRequest) -> Ordering {
    left.deadline_ns
        .cmp(&right.deadline_ns)
        .then(left.request_seq.cmp(&right.request_seq))
        .then(left.partition_order_key.cmp(&right.partition_order_key))
}

const SMALL_QUEUE_LINEAR_SCAN_MAX: usize = 32;

#[derive(Debug, Default)]
struct BarrierRequestQueue {
    small: Vec<QueuedBarrierRequest>,
    heap: BinaryHeap<std::cmp::Reverse<QueuedBarrierRequest>>,
    next_ordinal: u64,
}

impl BarrierRequestQueue {
    fn push(&mut self, request: BarrierRequest) {
        let queued = QueuedBarrierRequest {
            request,
            enqueue_ordinal: self.next_ordinal,
        };
        self.next_ordinal = self.next_ordinal.wrapping_add(1);
        if self.heap.is_empty() && self.small.len() < SMALL_QUEUE_LINEAR_SCAN_MAX {
            self.small.push(queued);
            return;
        }
        if self.heap.is_empty() {
            self.move_small_to_heap();
        }
        self.heap.push(std::cmp::Reverse(queued));
    }

    fn pop_best(&mut self) -> Option<BarrierRequest> {
        if let Some(queued) = self.heap.pop() {
            return Some(queued.0.request);
        }
        let (index, _) = self
            .small
            .iter()
            .enumerate()
            .min_by(|(_, left), (_, right)| left.cmp(right))?;
        Some(self.small.swap_remove(index).request)
    }

    fn is_empty(&self) -> bool {
        self.small.is_empty() && self.heap.is_empty()
    }

    fn len(&self) -> usize {
        self.small.len() + self.heap.len()
    }

    fn move_small_to_heap(&mut self) {
        self.heap.reserve(self.small.len());
        for queued in self.small.drain(..) {
            self.heap.push(std::cmp::Reverse(queued));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct QueuedBarrierRequest {
    request: BarrierRequest,
    enqueue_ordinal: u64,
}

impl Ord for QueuedBarrierRequest {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_requests(&self.request, &other.request)
            .then(self.enqueue_ordinal.cmp(&other.enqueue_ordinal))
    }
}

impl PartialOrd for QueuedBarrierRequest {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Validate single-process ownership for one storage key in v1.
pub fn validate_single_process_storage_key_conflict(conflict_detected: bool) -> Result<()> {
    if conflict_detected {
        return Err(DcqError::FailClosed(
            "multiple DCQ processes on one storage_key are unsupported in v1",
        ));
    }
    Ok(())
}

/// Validate barrier-coordinator startup constraints.
///
/// - `barrier_coordinator_enabled=true` requires `append_mode=mmap_shared_async`.
/// - `barrier_coordinator_max_in_flight >= 1`.
/// - When provided, min/max bounds must both exist, satisfy `1 <= min <= max`,
///   and `barrier_coordinator_max_in_flight` must fall inside `[min, max]`.
pub fn validate_barrier_coord_constraints(
    barrier_coordinator_enabled: bool,
    append_mode: &str,
    barrier_coordinator_max_in_flight: u64,
    barrier_coordinator_max_in_flight_min: Option<u64>,
    barrier_coordinator_max_in_flight_max: Option<u64>,
) -> Result<()> {
    if !barrier_coordinator_enabled {
        return Ok(());
    }
    if append_mode != "mmap_shared_async" {
        return Err(DcqError::FailClosed(
            "barrier_coordinator_enabled is permitted only for mmap_shared_async",
        ));
    }
    if barrier_coordinator_max_in_flight == 0 {
        return Err(DcqError::FailClosed(
            "barrier_coordinator_max_in_flight must be >= 1",
        ));
    }
    match (
        barrier_coordinator_max_in_flight_min,
        barrier_coordinator_max_in_flight_max,
    ) {
        (Some(min), Some(max)) => {
            if min == 0 || max == 0 || min > max {
                return Err(DcqError::FailClosed(
                    "barrier coordinator min/max bounds must satisfy 1 <= min <= max",
                ));
            }
            if barrier_coordinator_max_in_flight < min || barrier_coordinator_max_in_flight > max {
                return Err(DcqError::FailClosed(
                    "barrier_coordinator_max_in_flight outside configured bounds",
                ));
            }
        }
        (None, None) => {}
        _ => {
            return Err(DcqError::FailClosed(
                "barrier coordinator min/max bounds must be both set or both omitted",
            ));
        }
    }
    Ok(())
}
