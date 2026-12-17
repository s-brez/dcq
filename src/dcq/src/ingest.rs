//! Ingest-lane adapters and contract metrics.

use std::cell::RefCell;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use std::time::Instant;

use crossbeam_channel::{
    bounded, Receiver, RecvTimeoutError, SendTimeoutError, Sender, TrySendError,
};
use fastqueue::{copy_backend_kind, CopyBackendKind, FastQueue, ReadError, ReadStatus};

use crate::error::{DcqError, Result};
use crate::tailer::{
    validate_transport_dispatch_binding, validate_transport_handshake, TransportCapabilities,
    TransportDispatchBinding,
};
use crate::tier::{
    validate_ingest_adapter_contract, validate_redundancy_status,
    validate_redundancy_status_evidence, validate_single_queue_per_partition, IngestLaneMode,
    IngestQueueKind, RedundancyMember, RedundancyStatusEvidence,
};
use crate::writer_lock::PartitionWriterLock;

mod bp;
mod no_bp;
mod validation;

pub use self::bp::{
    bp_bounded_channel, BpBoundedAdapter, BpBoundedQueueReceiver, BpBoundedQueueSender,
    BpQueueContract, BpTrySendError,
};
pub use self::no_bp::{NoBpFastQueueAdapter, NoBpPayloadCopyError, NoBpPayloadPrefixCopyPeek};
#[cfg(test)]
pub(crate) use self::validation::validate_fastqueue_dependency_backend;
pub use self::validation::{
    validate_fastqueue_dependency_contract, validate_ingest_binding,
    validate_ingest_binding_with_partition_locks,
};
pub(crate) const RAW_CAPTURE_STAGED_PAYLOAD_HARD_STOP: &str =
    "raw ingress sink has uncommitted staged payload";
const NO_BP_SINK_CONTRACT_HARD_STOP: &str =
    "no_bp sink contract requires no-allocation, non-blocking, syscall-free, and runtime-observable append behavior";
const NO_BP_DIRECT_READ_REQUIRED_HARD_STOP: &str =
    "no_bp FastQueue DCQ path requires a preallocated direct-read sink buffer";

/// Sink contract used by ingest adapters.
pub trait RawCaptureSink {
    /// Append one raw ingress payload.
    fn append_raw(&mut self, payload: &[u8]) -> Result<()>;

    /// Return whether the sink can accept one more raw payload without
    /// replacing an uncommitted staged payload.
    fn raw_capture_staging_available(&self) -> bool {
        true
    }

    /// Runtime sink contract for the `ingest_lane_mode=no_bp` hot path.
    ///
    /// The strict contract requires non-blocking, no-allocation, and
    /// syscall-free behavior.
    /// Implementations that do not override this default are treated as
    /// unverified and are rejected by the no-bp adapter at runtime.
    fn no_bp_hot_path_contract(&self) -> NoBpHotPathSinkContract {
        NoBpHotPathSinkContract::unverified()
    }

    /// Runtime observation counters for `ingest_lane_mode=no_bp` hot-path checks.
    ///
    /// A strict no-bp contract requires this observation surface so the adapter
    /// can verify no new allocation/blocking/syscall events were observed on
    /// the sink hot-path call.
    fn no_bp_hot_path_runtime_observation(&self) -> Option<NoBpHotPathRuntimeObservation> {
        None
    }

    /// Append one raw ingress payload from the `ingest_lane_mode=no_bp` hot path.
    ///
    /// The default delegates to `append_raw`; no-bp sinks should override this
    /// to keep the hot path allocation-free and non-blocking.
    fn append_raw_no_bp_hot_path(&mut self, payload: &[u8]) -> Result<()> {
        self.append_raw(payload)
    }

    /// Optional preallocated destination for direct FastQueue reads.
    ///
    /// Sinks that return `Some` must make the full slice available without
    /// allocation and must not mark a staged payload until
    /// `commit_no_bp_direct_read_len` is called.
    fn no_bp_direct_read_buffer_mut(&mut self) -> Option<&mut [u8]> {
        None
    }

    /// Commit a direct FastQueue read into the sink staging area.
    fn commit_no_bp_direct_read_len(&mut self, _len: usize) -> Result<()> {
        Err(DcqError::HardStop(
            "no_bp direct FastQueue read buffer commit is unsupported by this sink",
        ))
    }

    /// Runtime sink contract for the `ingest_lane_mode=bp` append handoff path.
    ///
    /// The strict contract requires no-allocation, non-blocking, and
    /// syscall-free behavior for the sink append handoff itself.
    /// Implementations that do not override this default are treated as
    /// unverified and are rejected by the bp adapter at runtime.
    fn bp_hot_path_contract(&self) -> BpHotPathSinkContract {
        BpHotPathSinkContract::unverified()
    }

    /// Runtime observation counters for `ingest_lane_mode=bp` sink append checks.
    ///
    /// A strict bp contract requires this observation surface so the adapter
    /// can verify no new allocation/blocking/syscall events were observed on
    /// the sink append handoff.
    fn bp_hot_path_runtime_observation(&self) -> Option<BpHotPathRuntimeObservation> {
        None
    }

    /// Append one raw ingress payload from the `ingest_lane_mode=bp` append handoff.
    ///
    /// The default delegates to `append_raw`; bp sinks should override this to
    /// keep the append handoff allocation-free and non-blocking.
    fn append_raw_bp_hot_path(&mut self, payload: &[u8]) -> Result<()> {
        self.append_raw(payload)
    }
}

/// Sink contract for the certified no-bp FastQueue direct-read hot path.
pub trait NoBpDirectReadSink: RawCaptureSink {
    /// Return preallocated FastQueue read storage.
    ///
    /// The adapter checks `raw_capture_staging_available` before calling this
    /// method, so implementations can return the direct buffer without an
    /// `Option` branch on the steady-state path.
    fn no_bp_direct_read_buffer_mut_required(&mut self) -> &mut [u8];
}

/// Runtime contract for no-bp sink usage on the FastQueue consumer hot path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoBpHotPathSinkContract {
    /// True when sink append does not allocate on the hot path.
    pub no_allocation: bool,
    /// True when sink append does not block on the hot path.
    pub non_blocking: bool,
    /// True when sink append does not execute syscalls on the hot path.
    pub syscall_free: bool,
    /// True when sink exposes per-call runtime observation counters.
    pub runtime_observation_available: bool,
}

impl NoBpHotPathSinkContract {
    /// Strict no-bp hot-path contract.
    pub const fn strict() -> Self {
        Self {
            no_allocation: true,
            non_blocking: true,
            syscall_free: true,
            runtime_observation_available: true,
        }
    }

    /// Default unverified contract.
    pub const fn unverified() -> Self {
        Self {
            no_allocation: false,
            non_blocking: false,
            syscall_free: false,
            runtime_observation_available: false,
        }
    }

    fn is_strict(self) -> bool {
        self.no_allocation
            && self.non_blocking
            && self.syscall_free
            && self.runtime_observation_available
    }
}

/// Runtime no-bp sink hot-path observation snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NoBpHotPathRuntimeObservation {
    /// Monotonic count of sink-observed allocation events on no-bp append path.
    pub alloc_events_total: u64,
    /// Monotonic count of sink-observed blocking events on no-bp append path.
    pub blocking_events_total: u64,
    /// Monotonic count of sink-observed syscall events on no-bp append path.
    pub syscall_events_total: u64,
}

impl NoBpHotPathRuntimeObservation {
    /// Record a structurally preallocated append attempt.
    ///
    /// This is intentionally tiny and sink-local: if the caller has already
    /// preallocated `capacity` bytes, `payload_len <= capacity` proves the
    /// following `Vec::clear` + `extend_from_slice` append cannot allocate.
    /// Larger payloads are counted as allocation-risk observations before the
    /// sink fails closed.
    #[inline]
    pub fn observe_preallocated_append(&mut self, payload_len: usize, capacity: usize) {
        if payload_len > capacity {
            self.alloc_events_total = self.alloc_events_total.saturating_add(1);
        }
    }
}

/// Runtime contract for bp sink append handoff checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpHotPathSinkContract {
    /// True when sink append handoff does not allocate.
    pub no_allocation: bool,
    /// True when sink append handoff does not block.
    pub non_blocking: bool,
    /// True when sink append handoff does not execute syscalls.
    pub syscall_free: bool,
    /// True when sink exposes runtime observation counters for bp checks.
    pub runtime_observation_available: bool,
}

impl BpHotPathSinkContract {
    /// Strict bp append handoff contract.
    pub const fn strict() -> Self {
        Self {
            no_allocation: true,
            non_blocking: true,
            syscall_free: true,
            runtime_observation_available: true,
        }
    }

    /// Default unverified contract.
    pub const fn unverified() -> Self {
        Self {
            no_allocation: false,
            non_blocking: false,
            syscall_free: false,
            runtime_observation_available: false,
        }
    }

    fn is_strict(self) -> bool {
        self.no_allocation
            && self.non_blocking
            && self.syscall_free
            && self.runtime_observation_available
    }
}

/// Runtime bp sink append handoff observation snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BpHotPathRuntimeObservation {
    /// Monotonic count of sink-observed allocation events on bp append handoff.
    pub alloc_events_total: u64,
    /// Monotonic count of sink-observed blocking events on bp append handoff.
    pub blocking_events_total: u64,
    /// Monotonic count of sink-observed syscall events on bp append handoff.
    pub syscall_events_total: u64,
}

impl BpHotPathRuntimeObservation {
    /// Record a structurally preallocated append attempt.
    #[inline]
    pub fn observe_preallocated_append(&mut self, payload_len: usize, capacity: usize) {
        if payload_len > capacity {
            self.alloc_events_total = self.alloc_events_total.saturating_add(1);
        }
    }
}

/// `ingest_lane_mode=no_bp` metric snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NoBpIngestMetrics {
    /// `fastqueue_consumer_lag_bytes{consumer="dcq"}`.
    pub fastqueue_consumer_lag_bytes: u64,
    /// `fastqueue_consumer_overwrite_lag_bytes{consumer="dcq"}`.
    pub fastqueue_consumer_overwrite_lag_bytes: u64,
    /// `fastqueue_ingest_bytes_per_sec`.
    pub fastqueue_ingest_bytes_per_sec: u64,
    /// Ingested bytes total for sizing audits.
    pub fastqueue_ingest_bytes_total: u64,
    /// `fastqueue_overwrite_events_total{consumer="dcq"}`.
    pub fastqueue_overwrite_events_total: u64,
    /// `fastqueue_overwritten_bytes_total`.
    pub fastqueue_overwritten_bytes_total: u64,
    /// Invalid-size observations treated as overwrite/data-loss incidents.
    pub fastqueue_invalid_size_total: u64,
    /// No-bp sink contract violations consumed by the runtime incident gate.
    pub dcq_ingest_contract_violations_total: u64,
}

/// `ingest_lane_mode=bp` metric snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BpIngestMetrics {
    /// `dcq_ingest_queue_occupancy_bytes{mode="bp"}`.
    pub dcq_ingest_queue_occupancy_bytes: u64,
    /// `dcq_ingest_backpressure_active{mode="bp"}`.
    pub dcq_ingest_backpressure_active: bool,
    /// `dcq_ingest_backpressure_block_us_total{mode="bp"}`.
    pub dcq_ingest_backpressure_block_us_total: u64,
    /// `dcq_ingest_contract_violations_total{mode="bp"}`.
    pub dcq_ingest_contract_violations_total: u64,
    /// Ingested payload bytes total for sizing audits.
    pub dcq_ingest_bytes_total: u64,
}

/// FastQueue data-loss policy inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastQueueLossPolicyInput {
    /// Certified mode flag.
    pub certified: bool,
    /// Lossless capture requirement flag.
    pub lossless_required: bool,
    /// Whether overflow/overwrite/invalid-size data loss was detected.
    pub data_loss_detected: bool,
    /// Current lossless state before evaluation.
    pub lossless_before: bool,
}

/// FastQueue data-loss policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastQueueLossPolicyDecision {
    /// Effective lossless state after applying this observation.
    pub lossless_after: bool,
}

/// Enforce FastQueue loss policy for no-bp ingest.
pub fn evaluate_fastqueue_loss_policy(
    input: FastQueueLossPolicyInput,
) -> Result<FastQueueLossPolicyDecision> {
    if !input.data_loss_detected {
        return Ok(FastQueueLossPolicyDecision {
            lossless_after: input.lossless_before,
        });
    }
    if input.certified || input.lossless_required {
        return Err(DcqError::HardStop(
            "fastqueue data-loss detection requires hard-stop in lossless/certified mode",
        ));
    }
    Ok(FastQueueLossPolicyDecision {
        lossless_after: false,
    })
}

/// Runtime inputs for staged ingest + disk-budget governor policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagedIngestGovernorInput {
    /// Active ingest lane mode.
    pub mode: IngestLaneMode,
    /// Whether lane/queue contract validation succeeded.
    pub queue_contract_satisfied: bool,
    /// Whether disk-budget governor requires hard-stop.
    pub disk_budget_hard_stop_required: bool,
}

/// Validate staged ingest and disk-budget hard-stop policy.
pub fn validate_staged_ingest_governor(input: StagedIngestGovernorInput) -> Result<()> {
    if !input.queue_contract_satisfied {
        return Err(DcqError::FailClosed(
            "staged ingest lane contract is not satisfied",
        ));
    }
    let _ = input.mode;
    if input.disk_budget_hard_stop_required {
        return Err(DcqError::HardStop(
            "disk-budget critical breach requires immediate hard-stop (no pause semantics)",
        ));
    }
    Ok(())
}

/// Startup control-plane contract inputs for one partition ingest binding.
#[derive(Debug, Clone)]
pub struct StartupControlPlaneBindingInput<'a> {
    /// Local node id for redundancy status membership checks.
    pub local_node_id: &'a str,
    /// Minimum distinct live fault domains required by redundancy status.
    pub redundancy_min_edges: u32,
    /// Current redundancy status member set.
    pub redundancy_members: &'a [RedundancyMember],
    /// Current monotonic redundancy status epoch.
    pub redundancy_status_epoch: u64,
    /// Whether the redundancy-status channel has authenticated sender identity.
    pub redundancy_status_authenticated: bool,
    /// Whether the redundancy-status sender is authorized for this venue/surface.
    pub redundancy_status_authorized: bool,
    /// Redundancy status scope/freshness/signature evidence.
    pub redundancy_status_evidence: RedundancyStatusEvidence<'a>,
    /// Configured transport profile id.
    pub configured_transport_profile_id: &'a str,
    /// Adapter-selected transport profile id at startup dispatch.
    pub adapter_transport_profile_id: &'a str,
    /// Edge capabilities for startup handshake.
    pub edge_capabilities: &'a TransportCapabilities,
    /// Aggregator capabilities for startup handshake.
    pub aggregator_capabilities: &'a TransportCapabilities,
}

/// Validate startup control-plane gates for ingest lifecycle admission.
///
/// This gate is intended for startup/runtime lifecycle code paths that must
/// enforce redundancy status and transport profile binding before ingest.
pub fn validate_startup_control_plane_binding(
    input: StartupControlPlaneBindingInput<'_>,
) -> Result<TransportDispatchBinding> {
    if !input.redundancy_status_authenticated {
        return Err(DcqError::FailClosed(
            "redundancy status channel must be authenticated",
        ));
    }
    if !input.redundancy_status_authorized {
        return Err(DcqError::FailClosed(
            "redundancy status sender is not authorized",
        ));
    }
    validate_redundancy_status_evidence(
        input.redundancy_status_evidence,
        input.redundancy_status_epoch,
        input.redundancy_min_edges,
        input.redundancy_members,
    )?;
    validate_redundancy_status(
        input.local_node_id,
        input.redundancy_min_edges,
        input.redundancy_members,
    )?;
    let dispatch_binding = validate_transport_dispatch_binding(
        input.configured_transport_profile_id,
        input.adapter_transport_profile_id,
    )?;
    if input.edge_capabilities.transport_profile_id != dispatch_binding.transport_profile_id()
        || input.aggregator_capabilities.transport_profile_id
            != dispatch_binding.transport_profile_id()
    {
        return Err(DcqError::FailClosed(
            "transport profile handshake id must match startup dispatch binding",
        ));
    }
    validate_transport_handshake(input.edge_capabilities, input.aggregator_capabilities)?;
    Ok(dispatch_binding)
}

#[cfg(test)]
mod tests;
