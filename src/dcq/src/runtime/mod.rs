//! DCQ runtime entrypoint and shared helper surface.
//!
//! Startup, drift, progression, and certification gate implementations fan
//! out under `src/dcq/src/runtime/gates/`, while lifecycle, publisher,
//! durability, and acceptance-cursor wiring remain re-exported from this module.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use memmap2::{MmapMut, MmapOptions};
#[cfg(target_os = "linux")]
use nix::libc;
#[cfg(target_os = "linux")]
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
use serde_json::{Map, Value};
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::convert::TryInto;

use crate::acceptance_cursor::{
    acceptance_cursor_affected_scope, append_acceptance_cursor_log_entry, derive_replay_start,
    evaluate_acceptance_cursor_update_authorization_with_ledger, evaluate_replay_backoff,
    replay_budget_exhausted, validate_acceptance_cursor_update, AcceptanceCursorAuthConfig,
    AcceptanceCursorAuthDecision, AcceptanceCursorIdentityTuple, AcceptanceCursorUpdate,
    AcceptanceCursorUpdateDecision, ReplayBackoffDecision, ReplayStartDecision,
};
use crate::append::{
    enforce_hot_path_policy, seal_homogeneous_block_refs_into,
    seal_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn,
    seal_raw_capture_payload_batch_into_segment, select_crc_kernel_family,
    validate_append_thread_isolation, validate_block_crc,
    validate_crc32c_startup_dispatch_and_throughput, AppendLimits, AppendRecordRef,
    Crc32cThroughputGbps, CrcKernelFamily, HotPathObservationCounts, NormalizedDbnPayloadBatch,
    RawCapturePayloadBatch, SealRuntimePolicy, WriterLivenessMonitor,
};
use crate::barrier::{
    append_incident_ledger_entry, append_incident_ledger_entry_with_scope,
    snapshot_io_uring_setup_flags_observations, validate_barrier_thread_contract, BarrierBackend,
    CommitProgress, IncidentLedgerAppendInput, IncidentLedgerReason, IncidentRecoveryState,
    PreparedBarrierInFlightSnapshot, PreparedBarrierOperation, PreparedBarrierPhaseState,
    PreparedBarrierSegmentFile, PreparedBarrierTiming, RuntimeTimingStart,
    INCIDENT_LEDGER_DETAIL_MAX_BYTES, PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES,
};
use crate::cert::{
    cert_profile_digest_sha256, evaluate_cert_state, load_storage_profiles_files_from_dir,
    parse_cert_state_label, runtime_drift_recheck_due, select_storage_profile_across_files,
    validate_cert_environment_paths_with_profile_and_probes,
    validate_cert_profiles_source_of_truth_dir, validate_certified_build_specialization,
    validate_required_cert_artifacts_with_profile, validate_runtime_drift_recheck_seconds,
    CertEvaluation, CertEvaluationInput, CertState, StorageProfile,
};
#[cfg(debug_assertions)]
use crate::checkpoint::{
    decode_checkpoint_snapshot, decode_publisher_checkpoint_payload,
    decode_raw_terminal_checkpoint_payload,
};
use crate::checkpoint::{
    encode_publisher_checkpoint_payload, encode_raw_terminal_checkpoint_payload,
    resolve_required_checkpoint_tailer_ids, TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL,
};
use crate::config::{
    validate_dirty_headroom_coupling, validate_fastqueue_no_bp_payload_contract,
    validate_io_path_policy, validate_retention_feasibility, validate_startup_scan_pipeline_policy,
    validate_tier_filesystem_isolation, validate_transport_capabilities,
    validate_tuning_paths_same_fs, FastQueueNoBpPayloadContractInput, IoPathPolicyInput,
    RetentionFeasibilityInput,
};
use crate::constants::{
    align_up, BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES, DATA_START, DCS_COMMIT_MARKER_ENTRY_BYTES,
    RECORD_ALIGN_BYTES, SEGMENT_FOOTER_BYTES,
};
use crate::coordinator::{
    validate_barrier_coord_constraints, BarrierCoordinator, BarrierKind, BarrierRequest,
};
use crate::eligibility::{
    enforce_eligibility_hot_path_policy, enforce_header_only_fast_path,
    evaluate_ts_event_eligibility, resolve_header_only_eligibility,
    validate_static_eligibility_table_policy, EligibilityTable, EligibilityVerdict,
};
use crate::error::{DcqError, Result};
use crate::identity::{DcqIdentity, DcqKind};
use crate::ingest::{
    evaluate_fastqueue_loss_policy, validate_ingest_binding, validate_staged_ingest_governor,
    validate_startup_control_plane_binding, BpHotPathRuntimeObservation, BpHotPathSinkContract,
    BpIngestMetrics, FastQueueLossPolicyInput, NoBpHotPathRuntimeObservation,
    NoBpHotPathSinkContract, NoBpIngestMetrics, RawCaptureSink, StagedIngestGovernorInput,
    StartupControlPlaneBindingInput,
};
use crate::layout::{BlockFooter, BlockHeader, RecordHeader, RecordKind};
use crate::lifecycle::read_segment_header;
use crate::manifest::validate_manifest_same_filesystem;
use crate::marker::validate_marker_dirty_startup_self_test;
use crate::metrics::{
    append_ceiling_gap_bundle_v2_jsonl, append_vm_writeback_ts_jsonl, emit_publisher_hint_counters,
    emit_recovery_hint_counters, emit_scrubber_ioprio_counters,
    validate_required_metric_family_catalog, CeilingGapSampleV2, VmWritebackSample,
};
use crate::msgid::MsgIdHexHeaderValue;
use crate::prune::{
    compute_prune_eligible_segments, evaluate_tier_prune_eligibility,
    resolve_prune_eligibility_source, validate_prune_disk_budget_policy,
    validate_pruner_batch_policy, PruneEligibilitySource, PrunerBatchInput,
    ReplayCandidateIndexEntry, TierPruneEligibilityDecision, TierPruneEligibilityInput,
};
use crate::reason::NotCertifiedReasonCode;
use crate::recovery::{PartitionRecoverySegmentResult, RecoveryScanConfig};
use crate::replay_admission::{
    ReplayAdmissionCoalescer, ReplayAdmissionEmitOutcome, ReplayAdmissionLane,
    ReplayAdmissionMetadata, TerminalRange,
};
use crate::scheduler::{
    evaluate_scheduler_mode, scheduler_psi_threshold_exceeded,
    scheduler_signal_blind as evaluate_scheduler_signal_blind, select_scheduler_maintenance_role,
    SchedulerDecisionRing, SchedulerDecisionTrace, SchedulerMaintenanceInput,
    SchedulerMaintenanceRequests, SchedulerMaintenanceRole, SchedulerMode, SchedulerSignals,
    SchedulerThresholds,
};
use crate::scrub::{
    apply_background_io_cgroup_policy_outcome, audit_background_io_cgroup_residency_outcome,
    decide_scrub_startup, evaluate_background_io_token_bucket, evaluate_scrub_backlog,
    read_scrub_ledger, run_scrub_ioprio_runtime_gate, BackgroundIoCgroupApplyOutcome,
    BackgroundIoCgroupLane, BackgroundIoCgroupPolicy, BackgroundIoTokenBucketInput,
    BackgroundIoTokenBucketPolicy, BackgroundIoTokenBucketState, BackgroundIoWorkCost,
    ScrubBacklogInput, ScrubIoPriorityDecision, ScrubIoPriorityRuntimeDecision,
    ScrubIoPriorityRuntimeInput, ScrubStartupDecision, ScrubStartupPolicyInput,
};
use crate::segment::partition_key_from_partition_dir;
use crate::tailer::{
    build_publish_headers_from_binding_prevalidated, classify_publisher_hint_errno,
    classify_publisher_ioprio_errno, evaluate_transport_epoch_renegotiation,
    validate_jetstream_stream_config_attestation, validate_node_id_binding,
    validate_publisher_committed_read_fault, validate_publisher_hint_fd_provenance,
    validate_publisher_ioprio_runtime_policy, validate_transport_capability_manifest_digest,
    JetstreamPublishConfig, JetstreamStreamConfigAttestation, PublishHeaderBinding, PublishHeaders,
    PublisherCommittedReadFault, PublisherHintFdProvenance, PublisherHintOutcome,
    PublisherIoPriorityClass, PublisherIoPriorityOutcome, TransportCapabilities,
    TransportCapabilityManifest, TransportDispatchBinding, TransportEpochAction,
};
use crate::tier::{
    latch_partition_profile, validate_latched_partition_profile,
    validate_latched_profile_resolution, validate_publish_requires_replay_admission,
    validate_raw_before_normalize, validate_raw_excluded_from_replay_payload,
    validate_raw_tier_append_record, validate_raw_tier_committed_only_visibility,
    validate_raw_tier_recovery_only, validate_redundancy_status,
    validate_redundancy_status_evidence, validate_replay_admission_append_order,
    validate_tier_record_kind, IngestLaneMode, IngestQueueKind, LatchedPartitionProfile,
    RedundancyMember, RedundancyStatusEvidence, SourceKind,
};
use crate::tuning::{
    canonical_json_sha256, validate_required_probe_set, validate_tuning_lock, TuningLock,
    TuningReport,
};
use crate::writeback::{
    publish_publisher_cache_eviction_range, CacheEvictionClampInput, CacheEvictionCoordinator,
    CacheEvictionRequest,
};
use crate::writer_lock::PartitionWriterLock;

const CONTROL_LOOP_TRACE_CAPACITY: usize = 256;
const DEFAULT_COMMIT_MAX_DELAY_US_RESOLVED: u64 = 50;
const DEFAULT_COMMIT_MAX_RECORDS_RESOLVED: u64 = 256;
const DEFAULT_MAX_UNCOMMITTED_BYTES_RESOLVED: u64 = 256 * 1024 * 1024;
const DEFAULT_DURABILITY_MAX_DELAY_US_RESOLVED: u64 = 250;
const DEFAULT_WRITEBACK_MAX_BYTES_PER_SEC_EFFECTIVE: u64 = 0;
const CONTROL_LOOP_CONSECUTIVE_WINDOW_MIN: u8 = 2;
const CONTROL_LOOP_CLEAR_DWELL_WINDOW_MIN: u8 = 2;
const CONTROL_LOOP_OSCILLATION_DWELL_WINDOWS: u8 = 4;
use crate::storage::retention_floor as active_retention_target_min_seconds;
const APPEND_HOT_PATH_EVIDENCE_FILE: &str = "append_hot_path_evidence.json";
const APPEND_HOT_PATH_EVIDENCE_SCHEMA_VERSION: u64 = 1;
const APPEND_HOT_PATH_EVIDENCE_MODE: &str = "deterministic";
const APPEND_HOT_PATH_EVIDENCE_THREAD_ROLE: &str = "writer_append";
const CERTIFIED_SHARED_VCPU_CONTROL_LOOP_MAX_TICK_GAP_SECONDS: u64 = 1;

/// Append-thread seccomp install+verify attestation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendSeccompVerification {
    /// True when seccomp filter install+verify succeeded.
    pub verified: bool,
    /// OS thread id where install+verify was executed.
    pub thread_id: u64,
}

/// Startup hook signature for append-thread seccomp install+verify.
pub type AppendSeccompInstallVerifier = fn() -> Result<AppendSeccompVerification>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct AppendHotPathEvidence {
    observed_syscalls: Vec<String>,
    observed_alloc_count: u64,
    observed_lock_count: u64,
    observed_formatting_count: u64,
    observed_atomic_rmw_count: u64,
    attested_thread_id: Option<u64>,
}

fn resolve_append_hot_path_evidence(
    require_attested_evidence: bool,
    cert_paths: &[&Path],
    fallback_observed_syscalls: &[&str],
    fallback_observed_alloc_count: u64,
    fallback_observed_lock_count: u64,
    fallback_observed_formatting_count: u64,
    fallback_observed_atomic_rmw_count: u64,
) -> Result<AppendHotPathEvidence> {
    for root in cert_paths {
        let candidate = root.join(APPEND_HOT_PATH_EVIDENCE_FILE);
        if !candidate.exists() {
            continue;
        }
        let raw = fs::read_to_string(&candidate).map_err(|_| {
            DcqError::FailClosed("certified append hot-path evidence artifact is unreadable")
        })?;
        let value: Value = serde_json::from_str(&raw).map_err(|_| {
            DcqError::FailClosed("certified append hot-path evidence artifact is invalid JSON")
        })?;
        let object = value.as_object().ok_or(DcqError::FailClosed(
            "certified append hot-path evidence artifact must be an object",
        ))?;
        let schema_version =
            object
                .get("schema_version")
                .and_then(Value::as_u64)
                .ok_or(DcqError::FailClosed(
                    "certified append hot-path evidence schema_version is required",
                ))?;
        if schema_version != APPEND_HOT_PATH_EVIDENCE_SCHEMA_VERSION {
            return Err(DcqError::FailClosed(
                "certified append hot-path evidence schema_version mismatch",
            ));
        }
        let sampling_mode =
            object
                .get("sampling_mode")
                .and_then(Value::as_str)
                .ok_or(DcqError::FailClosed(
                    "certified append hot-path evidence sampling_mode is required",
                ))?;
        if sampling_mode != APPEND_HOT_PATH_EVIDENCE_MODE {
            return Err(DcqError::FailClosed(
                "certified append hot-path evidence must use deterministic sampling_mode",
            ));
        }
        let syscall_guard_verified = object
            .get("syscall_guard_verified")
            .and_then(Value::as_bool)
            .ok_or(DcqError::FailClosed(
                "certified append hot-path evidence syscall_guard_verified is required",
            ))?;
        if !syscall_guard_verified {
            return Err(DcqError::FailClosed(
                "certified append hot-path evidence requires syscall_guard_verified=true",
            ));
        }
        let allocator_guard_verified = object
            .get("allocator_guard_verified")
            .and_then(Value::as_bool)
            .ok_or(DcqError::FailClosed(
                "certified append hot-path evidence allocator_guard_verified is required",
            ))?;
        if !allocator_guard_verified {
            return Err(DcqError::FailClosed(
                "certified append hot-path evidence requires allocator_guard_verified=true",
            ));
        }
        let lock_guard_verified = object
            .get("lock_guard_verified")
            .and_then(Value::as_bool)
            .ok_or(DcqError::FailClosed(
                "certified append hot-path evidence lock_guard_verified is required",
            ))?;
        if !lock_guard_verified {
            return Err(DcqError::FailClosed(
                "certified append hot-path evidence requires lock_guard_verified=true",
            ));
        }
        let formatting_guard_verified = object
            .get("formatting_guard_verified")
            .and_then(Value::as_bool)
            .ok_or(DcqError::FailClosed(
                "certified append hot-path evidence formatting_guard_verified is required",
            ))?;
        if !formatting_guard_verified {
            return Err(DcqError::FailClosed(
                "certified append hot-path evidence requires formatting_guard_verified=true",
            ));
        }
        let atomic_rmw_guard_verified = object
            .get("atomic_rmw_guard_verified")
            .and_then(Value::as_bool)
            .ok_or(DcqError::FailClosed(
                "certified append hot-path evidence atomic_rmw_guard_verified is required",
            ))?;
        if !atomic_rmw_guard_verified {
            return Err(DcqError::FailClosed(
                "certified append hot-path evidence requires atomic_rmw_guard_verified=true",
            ));
        }
        let observed_alloc_count = object
            .get("observed_alloc_count")
            .and_then(Value::as_u64)
            .ok_or(DcqError::FailClosed(
                "certified append hot-path evidence observed_alloc_count is required",
            ))?;
        let observed_lock_count = object
            .get("observed_lock_count")
            .and_then(Value::as_u64)
            .ok_or(DcqError::FailClosed(
                "certified append hot-path evidence observed_lock_count is required",
            ))?;
        let observed_formatting_count = object
            .get("observed_formatting_count")
            .and_then(Value::as_u64)
            .ok_or(DcqError::FailClosed(
                "certified append hot-path evidence observed_formatting_count is required",
            ))?;
        let observed_atomic_rmw_count = object
            .get("observed_atomic_rmw_count")
            .and_then(Value::as_u64)
            .ok_or(DcqError::FailClosed(
                "certified append hot-path evidence observed_atomic_rmw_count is required",
            ))?;
        let thread_role =
            object
                .get("thread_role")
                .and_then(Value::as_str)
                .ok_or(DcqError::FailClosed(
                    "certified append hot-path evidence thread_role is required",
                ))?;
        if thread_role != APPEND_HOT_PATH_EVIDENCE_THREAD_ROLE {
            return Err(DcqError::FailClosed(
                "certified append hot-path evidence thread_role must be writer_append",
            ));
        }
        let attested_thread_id =
            object
                .get("thread_id")
                .and_then(Value::as_u64)
                .ok_or(DcqError::FailClosed(
                    "certified append hot-path evidence thread_id is required",
                ))?;
        if attested_thread_id == 0 {
            return Err(DcqError::FailClosed(
                "certified append hot-path evidence thread_id must be non-zero",
            ));
        }
        let observed_syscalls_raw = object
            .get("observed_syscalls")
            .and_then(Value::as_array)
            .ok_or(DcqError::FailClosed(
                "certified append hot-path evidence observed_syscalls is required",
            ))?;
        let mut observed_syscalls = Vec::with_capacity(observed_syscalls_raw.len());
        for syscall in observed_syscalls_raw {
            let syscall = syscall.as_str().ok_or(DcqError::FailClosed(
                "certified append hot-path evidence observed_syscalls must contain strings",
            ))?;
            if syscall.is_empty() || !syscall.is_ascii() {
                return Err(DcqError::FailClosed(
                    "certified append hot-path evidence syscall names must be non-empty ASCII",
                ));
            }
            observed_syscalls.push(syscall.to_string());
        }

        return Ok(AppendHotPathEvidence {
            observed_syscalls,
            observed_alloc_count,
            observed_lock_count,
            observed_formatting_count,
            observed_atomic_rmw_count,
            attested_thread_id: Some(attested_thread_id),
        });
    }

    if require_attested_evidence {
        return Err(DcqError::FailClosed(
            "certified append hot-path evidence artifact is required",
        ));
    }

    let mut observed_syscalls = Vec::with_capacity(fallback_observed_syscalls.len());
    for syscall in fallback_observed_syscalls {
        if syscall.is_empty() || !syscall.is_ascii() {
            return Err(DcqError::FailClosed(
                "append hot-path observed syscall names must be non-empty ASCII",
            ));
        }
        observed_syscalls.push((*syscall).to_string());
    }

    Ok(AppendHotPathEvidence {
        observed_syscalls,
        observed_alloc_count: fallback_observed_alloc_count,
        observed_lock_count: fallback_observed_lock_count,
        observed_formatting_count: fallback_observed_formatting_count,
        observed_atomic_rmw_count: fallback_observed_atomic_rmw_count,
        attested_thread_id: None,
    })
}

thread_local! {
    static RUNTIME_SCRUB_IOPRIO_OBSERVATION: RefCell<Option<ScrubIoPriorityRuntimeInput>> =
        const { RefCell::new(None) };
}

/// Publish one scrubber IO-priority observation for startup/drift runtime gates.
///
/// The runtime consumes this observation on the next startup/drift gate pass.
pub fn set_runtime_scrub_ioprio_observation(observation: ScrubIoPriorityRuntimeInput) {
    RUNTIME_SCRUB_IOPRIO_OBSERVATION.with(|slot| {
        *slot.borrow_mut() = Some(observation);
    });
}

/// Clear any pending scrubber IO-priority observation.
pub fn clear_runtime_scrub_ioprio_observation() {
    RUNTIME_SCRUB_IOPRIO_OBSERVATION.with(|slot| {
        slot.borrow_mut().take();
    });
}

/// Internal state for deterministic shared-vCPU control-loop transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct RuntimeControlLoopModeState {
    throttled_active: bool,
    throttled_trigger_streak: u8,
    throttled_clear_streak: u8,
    oscillation_active: bool,
    oscillation_trigger_streak: u8,
    oscillation_clear_streak: u8,
    oscillation_dwell_remaining: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SchedulerSignalState {
    cpu_signals_unavailable: bool,
    scheduler_signal_blind: bool,
}

mod acceptance_cursor;
mod durability;
mod gates;
mod lifecycle;
mod publisher;

pub use acceptance_cursor::*;
pub use durability::*;
pub use gates::*;
pub use lifecycle::*;
pub use publisher::*;
