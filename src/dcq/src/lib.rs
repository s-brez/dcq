#![deny(unsafe_code)]
#![deny(rustdoc::broken_intra_doc_links)]
#![warn(missing_docs)]

//! Durable Capture Queue (DCQ) runtime and certification surfaces.
//!
//! This crate provides runtime ingest, append, barrier, recovery, retention,
//! and certification gates for Durable Capture Segment (DCS) logs, including
//! committed-boundary durability enforcement and certified fail-closed
//! validation paths.
//!
//! # Example
//! ```
//! use dcq::{format_segment_file_name, segment_id};
//!
//! let seg_id = segment_id(0x2a, 7).expect("valid segment id");
//! assert_eq!(seg_id, (0x2a_u64 << 16) | 7);
//! assert_eq!(
//!     format_segment_file_name(0x2a).expect("valid file id"),
//!     "seg.00000000002a"
//! );
//! ```

#[cfg(all(
    feature = "cert_profile_bare_metal",
    feature = "cert_profile_shared_vcpu"
))]
compile_error!(
    "certified build profile features are mutually exclusive: \
     enable only one of cert_profile_bare_metal/cert_profile_shared_vcpu/cert_profile_windows"
);
#[cfg(all(feature = "cert_profile_bare_metal", feature = "cert_profile_windows"))]
compile_error!(
    "certified build profile features are mutually exclusive: \
     enable only one of cert_profile_bare_metal/cert_profile_shared_vcpu/cert_profile_windows"
);
#[cfg(all(feature = "cert_profile_shared_vcpu", feature = "cert_profile_windows"))]
compile_error!(
    "certified build profile features are mutually exclusive: \
     enable only one of cert_profile_bare_metal/cert_profile_shared_vcpu/cert_profile_windows"
);

#[cfg(test)]
extern crate self as dcq;

#[cfg(doctest)]
#[doc = include_str!("../tests/ownership.md")]
mod ownership {}

mod acceptance_cursor;
mod append;
mod barrier;
mod cert;
mod checkpoint;
mod config;
mod constants;
mod coordinator;
mod crc32c;
mod disk_budget;
mod eligibility;
mod error;
mod failpoints;
mod hot_metrics;
mod identity;
mod ingest;
mod layout;
mod lifecycle;
mod manifest;
mod marker;
mod metrics;
mod msgid;
mod pool;
mod prepare;
mod prune;
#[path = "barrier/raw_only_disposition.rs"]
mod raw_only_disposition;
pub use raw_only_disposition::{
    raw_only_disposition_resolves, raw_only_planned_range, RawOnlyDispositionDetail,
    HELD_RAW_DISPOSITION_PENDING_FILE, RAW_ONLY_QUARANTINE_PLAN_PREFIX,
};
mod reason;
mod recovery;
mod replay_admission;
mod runtime;
mod scheduler;
mod scrub;
#[cfg(target_os = "linux")]
mod storage_queue;
#[cfg(target_os = "linux")]
pub use cert::shared_root::{
    observe_calibration_service, observe_cold_storage, observe_process_mount,
    LinuxStorageCalibration,
};
#[cfg(target_os = "linux")]
pub use storage_queue::LinuxStorageQueue;
mod segment;
mod tailer;
mod tier;
mod tuning;
#[cfg(windows)]
mod windows_fs;
mod writeback;
mod writer_lock;

pub use acceptance_cursor::{
    append_acceptance_cursor_log_entry, compact_acceptance_cursor_log_startup,
    decode_acceptance_cursor_subject, derive_acceptance_cursor_signer_public_key_ed25519,
    derive_replay_start, encode_acceptance_cursor_subject,
    evaluate_acceptance_cursor_update_authorization,
    evaluate_acceptance_cursor_update_authorization_with_ledger, evaluate_replay_backoff,
    read_acceptance_cursor_log, replay_backoff_interval_ns, replay_budget_exhausted,
    sign_acceptance_cursor_update, validate_acceptance_cursor_auth_config,
    validate_acceptance_cursor_subject_match, validate_acceptance_cursor_update,
    AcceptanceCursorAuthConfig, AcceptanceCursorAuthDecision, AcceptanceCursorCompactionOutcome,
    AcceptanceCursorIdentityTuple, AcceptanceCursorLogLock, AcceptanceCursorSubjectParts,
    AcceptanceCursorUpdate, AcceptanceCursorUpdateDecision, ReplayBackoffDecision,
    ReplayStartDecision,
};
pub use append::{
    benchmark_crc32c_throughput_gbps, build_record_bytes, derive_upstream_dbn_payload_metadata,
    derive_upstream_dbn_record_metadata_at, encode_quarantine_payload, enforce_hot_path_policy,
    seal_homogeneous_block, seal_homogeneous_block_into, seal_homogeneous_block_refs_into,
    seal_homogeneous_block_with_policy, seal_normalized_dbn_payload_batch_into,
    seal_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn,
    seal_raw_capture_payload_batch_into,
    seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn,
    select_crc_kernel_family, validate_append_thread_isolation,
    validate_crc32c_startup_dispatch_and_throughput, validate_page_aligned_durability_boundary,
    AppendBufferLease, AppendBufferLeaseLocal, AppendBufferPool, AppendBufferPoolLocal,
    AppendLimits, AppendRecord, AppendRecordMetadata, AppendRecordRef, Crc32cThroughputGbps,
    CrcKernelFamily, DbnMicrokernelDerivedMetadata, HotPathDiagnostics, HotPathObservationCounts,
    NormalizedDbnPayloadBatch, RawCapturePayloadBatch, SealRuntimePolicy, SealedBlock,
    TrustedNormalizedDbnPayloadBatch, ValidatedUpstreamDbnRecordMetadata, WriterLivenessMonitor,
    QUAR_DIAG_MAX_BYTES,
};
pub use barrier::sync_storage_metadata;
pub use barrier::{
    append_incident_ledger_entry, append_incident_ledger_entry_with_scope,
    append_incident_ledger_entry_with_scope_and_drill, append_incident_to_held_cut,
    append_ledger_entry, apply_barrier, apply_barrier_with_registered_tailer_states,
    apply_barrier_with_required_tailer_ids, decode_incident_ledger_entry,
    ensure_capture_admission_transition, ensure_storage_isolation_incident,
    inspect_incident_ledger, inspect_ledger_page, inspect_ledger_prefix,
    mark_segment_header_writeback_dirty, outstanding_capture_pause, prepare_held_incident_frame,
    prepared_barrier_phase_label, read_incident_ledger_frame, read_ledger_entries,
    record_invariant_violation_and_hard_stop, record_writeback_completed_end,
    resolve_barrier_backend, resolve_barrier_writeback_range_start,
    set_runtime_durability_timing_override_for_diagnostics,
    snapshot_runtime_barrier_writeback_fence_overlap, validate_barrier_thread_contract,
    validate_mmap_write_policy, validate_writeback_invariants, visit_complete_incidents,
    BarrierBackend, BarrierBackendConfig, BarrierOperation, CommitProgress,
    IncidentLedgerAppendInput, IncidentLedgerReason, IncidentLedgerRecord, IncidentRecoveryState,
    MmapWritePolicyInput, PreparedBarrierInFlightSnapshot,
    RuntimeBarrierWritebackFenceOverlapSnapshot, BARRIER_WRITEBACK_WAIT_AFTER_REASON_CATCHUP,
    BARRIER_WRITEBACK_WAIT_AFTER_REASON_COMMIT_MARKER_PAGE,
    BARRIER_WRITEBACK_WAIT_AFTER_REASON_CONVEYOR, BARRIER_WRITEBACK_WAIT_AFTER_REASON_INCREMENTAL,
    BARRIER_WRITEBACK_WAIT_AFTER_REASON_NONE, BARRIER_WRITEBACK_WAIT_AFTER_REASON_SEALED_DATA,
    BARRIER_WRITEBACK_WAIT_AFTER_REASON_SEGMENT_HEADER_PAGE,
    BARRIER_WRITEBACK_WAIT_AFTER_REASON_UNCONDITIONAL,
    BARRIER_WRITEBACK_WAIT_AFTER_REASON_ZERO_LAG_SKIP, INCIDENT_LEDGER_DETAIL_MAX_BYTES,
    PREPARED_BARRIER_PHASE_COMPLETION_PUBLISH, PREPARED_BARRIER_PHASE_DURABILITY_FENCE,
    PREPARED_BARRIER_PHASE_FAILED, PREPARED_BARRIER_PHASE_IDLE,
    PREPARED_BARRIER_PHASE_MARKER_PRECONDITION, PREPARED_BARRIER_PHASE_MARKER_WRITE,
    PREPARED_BARRIER_PHASE_PROGRESS_PUBLISH, PREPARED_BARRIER_PHASE_WRITEBACK_WAIT,
};
#[cfg(target_os = "linux")]
pub use barrier::{
    LinuxAllocationFloor, LinuxAppenderSegment, LinuxBarrierCommitObservation, LinuxBarrierDevice,
    LinuxPartitionBarrier, LinuxPartitionBarrierObserver, LinuxPendingAllocation,
    LinuxRetentionPopulation,
};
pub use cert::{
    cert_profile_digest_sha256, compiled_cert_profile_class, detect_wsl2_environment,
    evaluate_cert_state, evaluate_irq_isolation_probe_reasons, is_path_under_wsl_mnt,
    load_storage_profiles_file, load_storage_profiles_files_from_dir, parse_storage_profiles,
    profiles_file_digest_sha256, require_profile_target_cpu, required_cert_artifact_filenames,
    resolve_cert_claim_scope, runtime_drift_recheck_due, select_storage_profile,
    select_storage_profile_across_files, validate_boot_params_required, validate_build_tag,
    validate_cert_environment_paths, validate_cert_environment_paths_with_profile,
    validate_cert_environment_paths_with_profile_and_probes,
    validate_cert_profiles_source_of_truth_dir, validate_certified_build_specialization,
    validate_certified_profile_runtime_policies, validate_os_noise_profile_requirements,
    validate_required_cert_artifacts, validate_required_cert_artifacts_with_profile,
    validate_required_probes_exact, validate_runtime_drift_recheck_seconds,
    validate_shared_vcpu_cgroup_requirements, validate_userspace_env_forbidden_snapshot,
    CertClaimScope, CertEvaluation, CertEvaluationInput, CertState, CompiledCertProfileClass,
    StorageProfile, StorageProfilesFile,
};
pub use checkpoint::{
    decode_checkpoint_snapshot, decode_checkpoint_snapshot_valid_entries,
    decode_publisher_checkpoint_payload, decode_raw_terminal_checkpoint_payload,
    encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, register_tailer_checkpoint_state,
    register_tailer_checkpoint_state_with_allowed_tailer_ids,
    resolve_allowed_checkpoint_tailer_ids, resolve_required_checkpoint_tailer_ids,
    snapshot_tailer_checkpoint_entries,
    snapshot_tailer_checkpoint_entries_with_required_tailer_ids,
    snapshot_tailer_checkpoint_snapshot_bytes_with_required_tailer_ids,
    validate_marker_checkpoint_snapshot_with_required_tailer_ids, validate_required_tailer_ids,
    write_checkpoint_entries, write_checkpoint_snapshot_bytes, CheckpointEntry,
    CheckpointSnapshotEncoding, PublisherCheckpointPayload, TailerCheckpointStateHandle,
    REQUIRED_TAILER_IDS_V1, SUPPORTED_TAILER_IDS_V1, TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL,
    TAILER_ID_REPLAY_INDEX_HINT,
};
pub use config::{
    jetstream_v1_optional_capabilities, jetstream_v1_required_capabilities,
    resolve_commit_max_delay_us, resolve_config_with_profile_defaults,
    resolve_durability_max_delay_us, resolve_writeback_bounds, transport_required_capability_floor,
    validate_append_minor_fault_budget, validate_append_mode_label,
    validate_background_agent_constraints, validate_barrier_coordinator_inflight,
    validate_barrier_epoch_bounds, validate_block_bytes_total_max_u32,
    validate_cache_hot_window_policy, validate_commit_max_bytes_bounds,
    validate_config_delivery_trusted, validate_debug_features_allowed,
    validate_dirty_headroom_coupling, validate_disk_budget_reserve_file_policy,
    validate_fastqueue_capacity, validate_fastqueue_capacity_matches_header,
    validate_fastqueue_no_bp_payload_contract, validate_fastqueue_no_bp_peak_stall_capacity,
    validate_fastqueue_write_block_bytes, validate_io_path_policy,
    validate_legacy_fastqueue_keys_absent, validate_minmax_u64_bounds,
    validate_pinned_hot_window_policy, validate_ratio_gates_configuration,
    validate_raw_cache_window_policy, validate_raw_streaming_store_cutoff_policy,
    validate_records_bytes_max_bound, validate_replay_admission_constraints,
    validate_replay_controls, validate_replay_index_checkpoint_bounds,
    validate_required_profile_default_keys, validate_required_profile_default_keys_for_mode,
    validate_retention_feasibility, validate_roll_guard_safety_factor,
    validate_scheduler_ratio_threshold_defaults, validate_scrub_startup_catchup_v1,
    validate_seal_controller_mode, validate_shared_config_strictest_constraint,
    validate_single_pass_crc_required, validate_soft_affinity_controls,
    validate_startup_scan_pipeline_policy, validate_storage_key_defaults_mapping,
    validate_storage_key_lock_conflict, validate_streaming_store_cutoff_policy,
    validate_tier_filesystem_ids, validate_tier_filesystem_isolation,
    validate_transport_capabilities, validate_tuning_paths_same_fs,
    validate_visibility_seal_target, validate_write_profiles_allowed,
    FastQueueNoBpPayloadContractInput, IoPathPolicyInput, PretouchRuntimeInput,
    ResolvedWritebackBounds, RetentionFeasibilityInput, WritebackBoundsInput,
};
pub use constants::{
    align_up, BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES, COMMIT_MARKER_REGION_BYTES,
    COMMIT_MARKER_SLOT_BYTES, DATA_START, DCQ_U32_UNDEF, DCQ_U64_UNDEF, DCS_FORMAT_VERSION,
    DCS_LAYOUT_KIND, DCS_RECORD_HEADER_BYTES, DIAG_HEADER_BYTES, QUAR_PREFIX_BYTES,
    RECORD_ALIGN_BYTES, SEGMENT_FOOTER_BYTES, SEGMENT_HEADER_BYTES,
};
pub use coordinator::{
    standalone_metadata_barrier_grant, validate_barrier_coord_constraints,
    validate_metadata_barrier_grant_path, validate_single_process_storage_key_conflict,
    BarrierCoordinator, BarrierKind, BarrierRequest, MetadataBarrierGrant,
};
pub use crc32c::{
    crc32c_append, crc32c_hardware_available, crc32c_of, crc32c_of_excluding, CRC32C_TEST_VECTOR,
};
pub use disk_budget::{
    compute_retention_headroom, DiskBudgetConfig, DiskBudgetStatus, ReserveFileGovernor,
    RetentionHeadroom, RetentionHeadroomInput,
};
pub use eligibility::{
    enforce_eligibility_hot_path_policy, enforce_header_only_fast_path,
    evaluate_ts_event_eligibility, resolve_header_only_eligibility,
    validate_static_eligibility_table_policy, EligibilityRule, EligibilityTable,
    EligibilityVerdict, HeaderOnlyEligibility,
};
pub use error::{BarrierPressure, DcqError, Result};
pub use failpoints::{
    failpoint_hooks_compiled_for_diagnostics, validate_power_loss_crash_points,
    POWER_LOSS_CRASH_POINTS_V1,
};
pub use hot_metrics::{
    dcq_hot_metric_snapshot_publisher, publish_dcq_hot_snapshot_to_registry,
    publish_dcq_hot_snapshot_to_runtime_gate_registry, DcqColdMetricPublisher, DcqHotMetricLane,
    DcqHotMetricReader, DcqHotMetricSnapshotPublisher, DcqHotMetrics, DcqIncidentReasonClass,
    DcqMetricTailer, DcqPartitionStateMetric, DcqPublishedMetricSnapshot,
    DcqPublishedMetricSnapshotStore, DCQ_COMMIT_LATENCY_US_BUCKETS, DCQ_HOT_METRIC_CATALOG_ID,
    DCQ_HOT_METRIC_FRESHNESS_BOUND_NS, DCQ_HOT_METRIC_MAX_RECORDS,
};
pub use identity::{
    alias_normalization_profile_id, alias_payload_lineage_id, is_windows_reserved_device,
    stream_identity_hash, validate_lineage_profile_identifier, validate_node_id,
    validate_prealiased_normalization_profile_id, validate_prealiased_payload_lineage_id,
    validate_subject, DcqIdentity, DcqKind, PartitionKey,
};
pub use ingest::{
    bp_bounded_channel, evaluate_fastqueue_loss_policy, validate_fastqueue_dependency_contract,
    validate_ingest_binding, validate_ingest_binding_with_partition_locks,
    validate_staged_ingest_governor, validate_startup_control_plane_binding, BpBoundedAdapter,
    BpBoundedQueueReceiver, BpBoundedQueueSender, BpHotPathRuntimeObservation,
    BpHotPathSinkContract, BpIngestMetrics, BpQueueContract, BpTrySendError,
    FastQueueLossPolicyDecision, FastQueueLossPolicyInput, NoBpDirectReadSink,
    NoBpFastQueueAdapter, NoBpHotPathRuntimeObservation, NoBpHotPathSinkContract,
    NoBpIngestMetrics, NoBpPayloadCopyError, NoBpPayloadPrefixCopyPeek, RawCaptureSink,
    StagedIngestGovernorInput, StartupControlPlaneBindingInput,
};
pub use layout::{
    BlockFooter, BlockHeader, CommitMarker, RecordHeader, RecordKind, SegmentFooter, SegmentHeader,
    SegmentHeaderInput, SegmentState,
};
#[cfg(unix)]
pub use lifecycle::read_segment_header_at_cold_retry;
pub use lifecycle::{
    next_new_file_id, next_recycled_segment_gen, publish_sealed_segment,
    read_retained_segment_footer, read_segment_header, read_segment_header_cold_retry,
    scan_partition_segments, scan_partition_segments_until, validate_recycled_header_transition,
    validate_sealed_segment_footer, validate_segment_state_transition_durable,
    PublishSealedSegmentInput, PublishedSealedSegment, SegmentInventoryEntry,
};
pub use manifest::{
    append_manifest_entry, append_manifest_entry_with_grant, read_manifest_entries,
    rebuild_manifest_entries_from_scan, rewrite_manifest_from_scan,
    rewrite_manifest_from_scan_with_grant, validate_manifest_same_filesystem,
    validate_manifest_single_writer_conflict, validate_partition_metadata_namespace, ManifestEntry,
};
pub use marker::{
    has_initial_commit_markers, pin_commit_marker_pages, read_commit_marker_slots,
    validate_marker_dirty_startup_self_test, validate_marker_pages_dirtied,
    verify_marker_read_only_enforced, CommitMarkerPin, CommitMarkerReadOnlyView,
};
pub use metrics::{
    append_ceiling_gap_bundle_v2_jsonl, append_vm_writeback_ts_jsonl, emit_publisher_hint_counters,
    emit_recovery_hint_counters, emit_scrubber_ioprio_counters,
    initialize_runtime_gate_metrics_registry, partition_metric_label_hash,
    readiness_headroom_bytes_equivalent, render_runtime_gate_metrics_prometheus,
    required_cert_metric_families, required_ingest_metric_families, runtime_gate_metrics_registry,
    validate_required_metric_family_catalog, CeilingGapSampleV2, ColdMetricsRegistry, MetricType,
    VmWritebackSample,
};
pub use msgid::{
    compute_payload_identity_hash, compute_publish_payload_identity_hash, encode_msg_id_hex,
    encode_record_seq_header, validate_msg_id_hex, MsgIdContext, MsgIdHexHeaderValue,
    RecordSeqHeaderValue,
};
pub use pool::{
    compute_prepared_segments_min_floor, compute_roll_guard_bytes_effective, PreparedPoolConfig,
    PreparedSegmentPool, RollGuardInput, SegmentRollAction, SegmentRollInput,
};
pub use prepare::{
    prepare_new_segment, prepare_new_segment_batch_with_barrier, prepare_new_segment_with_barrier,
    prepare_recycled_segment, validate_directory_flush_policy, MetadataBarrier,
    PrepareSegmentBatchPolicy, PrepareSegmentRequest, PreparedSegment, RecyclePreparedSegment,
    SyncDirBarrier,
};
#[cfg(target_os = "linux")]
pub use prune::inspect_retained_file_backing;
pub use prune::{
    append_replay_candidate_index_entry, compute_prune_eligible_segments, compute_recycle_decision,
    deallocate_certified_file_prefix, deallocate_pruned_segment_data,
    deallocate_pruned_segment_generation, evaluate_tier_prune_eligibility,
    mark_validated_sealed_segment_pruned, pruned_segment_reusable_bytes,
    quarantine_pruning_enabled_v1, read_replay_candidate_index, rebuild_replay_candidate_index,
    resolve_prune_eligibility_source, validate_prune_disk_budget_policy,
    validate_pruner_batch_policy, validate_replay_candidate_index_required, PruneEligibilitySource,
    PrunedSegmentDeallocation, PrunerBatchInput, RecycleDecision, ReplayCandidateIndexEntry,
    TierPruneEligibilityDecision, TierPruneEligibilityInput,
};
pub use reason::NotCertifiedReasonCode;
pub use recovery::{
    classify_recovery_failure, inspect_candidate_partition_replay_chain,
    inspect_candidate_partition_replay_chain_until, inspect_pruned_raw_terminal,
    inspect_recovery_sequence_floor, inspect_recovery_sequence_floor_until,
    inspect_segment_read_only_until, inspect_segment_read_only_with_config,
    inspect_segment_read_only_with_config_and_cursor_floor,
    inspect_segment_read_only_with_config_and_retained_horizon, newest_parseable_commit_marker,
    parse_dcs_record_region, read_raw_marker_slots, rebuild_recovery_sequence_floor,
    recover_candidate_partition_chain, recover_candidate_partition_chain_from_inventory,
    recover_candidate_partition_replay_chain, recover_partition,
    recover_partition_with_required_tailer_ids, recover_segment, recover_segment_with_config,
    recover_segment_with_config_and_cursor_floor,
    recover_segment_with_config_and_required_tailer_ids, recovered_runtime_durability_state,
    recovery_hint_errno_is_unsupported, resolve_external_side_effect_boundary,
    resolve_mmap_shared_async_committed_boundary, resolve_startup_scan_pipeline,
    scan_raw_recovery_segments_until, select_valid_commit_marker, validate_dcs_record_region,
    CandidateRecoveryChain, CandidateRecoverySegment, CandidateReplayRecoveryChain,
    CorruptionClass, DcsRecordRegion, MmapSharedAsyncBoundary, PartitionRecoverySegmentResult,
    PrunedRawTerminal, RawReplayInspection, RawReplayStep, RecoveryAuditTrace, RecoveryCursorFloor,
    RecoveryReplaySeed, RecoveryScanConfig, RecoveryScanIoBackend, RecoveryScanLimit,
    RecoveryScanResult, ResolvedStartupScanPipeline,
};
pub use replay_admission::{
    ReplayAdmissionCoalescer, ReplayAdmissionCoalescerConfig, ReplayAdmissionEmitOutcome,
    ReplayAdmissionLane, ReplayAdmissionMetadata, ReplayAdmissionMetadataBatch,
    ReplayAdmissionQueue, ReplayAdmissionState, ReplayAdmitRange, ReplayExcludeRange,
    TerminalDisposition, TerminalRange, REPLAY_ADMISSION_INLINE_METADATA,
    REPLAY_ADMISSION_PENDING_RANGE_CAPACITY_EXHAUSTED,
};
pub use runtime::{
    clear_runtime_scrub_ioprio_observation, evaluate_runtime_async_durability,
    run_runtime_acceptance_cursor_gate, run_runtime_barrier_coordinator_gate,
    run_runtime_bp_ingest_gate, run_runtime_drift_tick, run_runtime_no_bp_ingest_gate,
    run_runtime_prune_gate, run_runtime_publisher_send_gate, run_runtime_publisher_tailer_io_gate,
    run_runtime_redundancy_status_gate, run_runtime_replay_control_gate, run_runtime_startup,
    runtime_barrier_queue_reason_label, runtime_durability_timing_enabled_for_diagnostics,
    runtime_raw_barrier_effective_config_for_diagnostics, runtime_writeback_active_op_label,
    runtime_writeback_precondition_reason_label,
    set_runtime_barrier_deadline_budget_override_for_diagnostics,
    set_runtime_barrier_max_coalesce_override_for_diagnostics,
    set_runtime_commit_intent_batching_override_for_diagnostics,
    set_runtime_commit_intent_max_residence_override_for_diagnostics,
    set_runtime_scrub_ioprio_observation, validate_certified_environment_reasons,
    validate_runtime_bare_metal_cpu_isolation_enforcement,
    validate_runtime_transport_startup_binding, AppendSeccompVerification,
    RuntimeAcceptanceCursorDecision, RuntimeAcceptanceCursorInput, RuntimeAsyncDurabilityBacklog,
    RuntimeAsyncDurabilityCursors, RuntimeAsyncDurabilityDecision,
    RuntimeAsyncDurabilityHealthState, RuntimeAsyncDurabilityInput, RuntimeAsyncDurabilityPolicy,
    RuntimeAsyncDurabilityVolatileResidence, RuntimeBarrierCoordinatorDecision,
    RuntimeBarrierCoordinatorInput, RuntimeBpIngestInput, RuntimeCommitIntentFlushReason,
    RuntimeContiguousPrefixProofInput, RuntimeControlLoopOutput, RuntimeCpuIsolationEnforcement,
    RuntimeDbnSurfaceValidationInput, RuntimeDriftTickDecision, RuntimeDriftTickInput,
    RuntimeDurabilityAppender, RuntimeDurabilityCommit, RuntimeDurabilityCommitCompletion,
    RuntimeDurabilityCommitTiming, RuntimeDurabilityCompletionPollToken,
    RuntimeDurabilityPendingCommit, RuntimeDurabilityState, RuntimeDurableBlockProof,
    RuntimeIngestDecision, RuntimeJetstreamStartupInput, RuntimeLifecycleController,
    RuntimeMappedSegmentPretouchConfig, RuntimeMappedSegmentPretouchMode,
    RuntimeMappedSegmentPretouchSnapshot, RuntimeNoBpIngestInput, RuntimeNormalizationInput,
    RuntimeOwnershipFenceInput, RuntimePruneGateDecision, RuntimePruneGateInput,
    RuntimePublisherCacheEvictionInput, RuntimePublisherCommittedReadFaultInput,
    RuntimePublisherSendDecision, RuntimePublisherSendInput, RuntimePublisherTailerIoDecision,
    RuntimePublisherTailerIoInput, RuntimePublisherValidationMode,
    RuntimeRawBarrierEffectiveConfig, RuntimeRawCaptureSink, RuntimeRawPayloadPendingStage,
    RuntimeRawPayloadStage, RuntimeRawPayloadStageFillError, RuntimeRawPayloadWriter,
    RuntimeRawPayloadWriterError, RuntimeRedundancyStatusInput, RuntimeReplayControlDecision,
    RuntimeReplayControlInput, RuntimeRetentionPartitionInput, RuntimeStartupDecision,
    RuntimeStartupInput, RuntimeStartupRecoveryAudit, RuntimeStartupRecoveryInput,
    RuntimeStartupValidationInput, RuntimeTransportEpochInput, RuntimeTransportLineage,
    RuntimeTransportStartupInput, RUNTIME_BARRIER_QUEUE_REASON_ACTIVE_FENCE_RESIDENCE,
    RUNTIME_BARRIER_QUEUE_REASON_COMPLETION_POLL_DELAY, RUNTIME_BARRIER_QUEUE_REASON_HOST_BLACKOUT,
    RUNTIME_BARRIER_QUEUE_REASON_NONE, RUNTIME_BARRIER_QUEUE_REASON_SUBMISSION_RING_FULL,
    RUNTIME_BARRIER_QUEUE_REASON_UNKNOWN, RUNTIME_BARRIER_QUEUE_REASON_WORKER_WAKE_RUN,
    RUNTIME_BARRIER_QUEUE_REASON_WRITEBACK_NOT_READY, RUNTIME_WRITEBACK_ACTIVE_OP_CODE_MAX,
    RUNTIME_WRITEBACK_PRECONDITION_REASON_CODE_MAX,
};
pub use scheduler::{
    evaluate_scheduler_mode, scheduler_psi_threshold_exceeded, scheduler_signal_blind,
    select_scheduler_maintenance_role, SchedulerDecisionRing, SchedulerDecisionTrace,
    SchedulerMaintenanceInput, SchedulerMaintenanceRequests, SchedulerMaintenanceRole,
    SchedulerMode, SchedulerSignals, SchedulerThresholds,
};
pub use scrub::{
    append_scrub_ledger_entry, apply_background_io_cgroup_policy,
    apply_background_io_cgroup_policy_outcome, decide_scrub_ioprio, decide_scrub_startup,
    decode_scrub_ledger_entry, encode_scrub_ledger_entry, evaluate_background_io_token_bucket,
    evaluate_scrub_backlog, publish_scrub_cache_eviction_range, read_scrub_ledger,
    run_scrub_ioprio_runtime_gate, validate_scrub_startup, BackgroundIoCgroupApplyOutcome,
    BackgroundIoCgroupLane, BackgroundIoCgroupPolicy, BackgroundIoTokenBucketDecision,
    BackgroundIoTokenBucketInput, BackgroundIoTokenBucketPolicy, BackgroundIoTokenBucketState,
    BackgroundIoWorkCost, ScrubBacklogDecision, ScrubBacklogInput, ScrubConfig,
    ScrubIoPriorityClass, ScrubIoPriorityDecision, ScrubIoPriorityRuntimeDecision,
    ScrubIoPriorityRuntimeInput, ScrubLedgerEntry, ScrubStartupDecision, ScrubStartupPolicyInput,
};
pub use segment::{
    extract_file_id, extract_segment_gen, format_segment_file_name,
    format_segment_staging_file_name, parse_segment_file_name, partition_key_from_partition_dir,
    segment_id, validate_header_partition_path,
};
pub use tailer::{
    build_publish_headers, build_publish_headers_from_binding,
    build_publish_headers_from_binding_prevalidated, classify_publisher_hint_errno,
    classify_publisher_ioprio_errno, evaluate_transport_epoch_renegotiation,
    handle_transport_epoch_bump, jetstream_stream_config_attestation_payload,
    observe_publisher_hint_fd_provenance, publisher_hint_errno_is_unsupported,
    resolve_publish_header_binding, transport_capability_manifest_digest_sha256,
    validate_jetstream_publish_config, validate_jetstream_stream_config_attestation,
    validate_market_data_transport_binding, validate_node_id_binding,
    validate_publisher_committed_read_fault, validate_publisher_hint_fd_provenance,
    validate_publisher_ioprio_runtime_policy, validate_transport_capability_manifest_digest,
    validate_transport_dispatch_binding, validate_transport_handshake,
    validate_transport_manifest_matches_capabilities, JetstreamPublishConfig,
    JetstreamStreamConfigAttestation, MarketDataTransportBindingInput, PublishHeaderBinding,
    PublishHeaders, PublisherCommittedReadFault, PublisherHintFdProvenance,
    PublisherHintFdProvenanceMode, PublisherHintOutcome, PublisherIoPriorityClass,
    PublisherIoPriorityOutcome, TailerCommitted, TransportCapabilities,
    TransportCapabilityManifest, TransportDispatchBinding, TransportEpochAction,
};
pub use tier::{
    latch_partition_profile, partition_roll_required_for_version_change, redundancy_status_payload,
    stop_cause_invalidates_segment, validate_allowlisted_ed25519_signature,
    validate_ingest_adapter_contract, validate_latched_partition_profile,
    validate_latched_profile_resolution, validate_publish_requires_replay_admission,
    validate_quarantine_capacity, validate_quarantine_diag, validate_raw_before_normalize,
    validate_raw_excluded_from_replay_payload, validate_raw_terminal_progress,
    validate_raw_tier_append_record, validate_raw_tier_committed_only_visibility,
    validate_raw_tier_recovery_only, validate_redundancy_status,
    validate_redundancy_status_evidence, validate_replay_admission_append_order,
    validate_replay_admission_metadata_record_kind, validate_safe_simplifications,
    validate_single_queue_per_partition, validate_source_kind_constraints,
    validate_stop_cause_invalidation, validate_tier_record_kind, IngestLaneMode, IngestQueueKind,
    InvalidationCause, LatchedPartitionProfile, QuarantineCapacity, QuarantineDiag,
    QuarantineDiagCode, QuarantineDiagStage, RedundancyMember, RedundancyStatusEvidence,
    SourceKind, StreamAlignmentMode,
};
pub use tuning::{
    canonical_json_sha256, clamp_durability_max_delay_us, compare_candidates,
    compute_tuning_plan_digest, required_probe_ids, validate_required_probe_set,
    validate_tuning_lock, TuningLock, TuningPlan, TuningReport,
};
pub use writeback::{
    clamp_cache_eviction_request, publish_publisher_cache_eviction_range,
    validate_awsp_pinning_policy, validate_hugepage_policy, validate_pretouch_latency,
    validate_pretouch_policy, validate_pretouch_runtime_gate, AwspPinningPolicyInput,
    CacheEvictionClampInput, CacheEvictionCoordinator, CacheEvictionRequest, HugepagePolicy,
    HugepagePolicyInput, PretouchPolicy, WritebackCursors,
};
#[cfg(target_os = "linux")]
pub use writer_lock::activation::{
    raw_writer_generation_enrollment, ArmedRawWriter, RawWriterActivation, StagedRawWriter,
};
#[cfg(target_os = "linux")]
pub use writer_lock::raw_stop::{
    market_raw_stop_reference, retained_market_raw_stop_pair, retained_market_raw_stop_pair_until,
    MarketRawStopLineage, MARKET_RAW_QUEUE_STOP,
};
pub use writer_lock::PartitionWriterLock;

pub mod incident;
pub mod storage;
