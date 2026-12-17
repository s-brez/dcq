use super::*;

/// Runtime startup attestation inputs for `transport_profile_id=jetstream.v1`.
#[derive(Debug)]
pub struct RuntimeJetstreamStartupInput<'a> {
    /// Active publish config resolved for this partition.
    pub publish_config: JetstreamPublishConfig,
    /// Signed stream-config attestation snapshot.
    pub attestation: &'a JetstreamStreamConfigAttestation,
    /// Static signer-key allowlist keyed by `signer_key_id`.
    pub signer_allowlist: &'a HashMap<String, String>,
    /// Expected subject set.
    pub subjects: &'a [String],
    /// Expected stream retention policy.
    pub retention_policy: &'a str,
    /// Expected maximum accepted message size.
    pub max_message_size_bytes: i32,
    /// Expected stream byte-retention limit.
    pub max_bytes: i64,
    /// Expected stream age-retention limit.
    pub max_age_s: u64,
}

/// Runtime startup transport gates that must complete before publisher tailer.
#[derive(Debug)]
pub struct RuntimeTransportStartupInput<'a> {
    /// Canonical control-plane manifest for selected transport profile.
    pub transport_capability_manifest: &'a TransportCapabilityManifest,
    /// Authenticated publisher principal binding for local `node_id`.
    pub authenticated_publisher_node_id: &'a str,
    /// Optional `jetstream.v1` stream-config attestation inputs.
    pub jetstream: Option<RuntimeJetstreamStartupInput<'a>>,
}

/// Runtime startup recovery input for partition scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeStartupRecoveryInput<'a> {
    /// Partition directories to recover before ingest admission.
    /// Each raw key requires its own directory at the same index.
    /// Include the matching candidate partition for each live raw prefix.
    /// The caller must durably close crash gaps before startup can succeed.
    pub partition_dirs: &'a [&'a Path],
    /// Startup recovery scan configuration.
    pub scan_config: RecoveryScanConfig,
}

/// Runtime startup input bundle for control-plane/cert/scheduler gates.
#[derive(Debug)]
pub struct RuntimeStartupInput<'a> {
    /// Startup config + ingest validator bundle (fail-closed).
    pub startup_validation: RuntimeStartupValidationInput<'a>,
    /// Startup recovery scan inputs (executed before ingest admission).
    pub startup_recovery: RuntimeStartupRecoveryInput<'a>,
    /// Startup control-plane binding input.
    pub control_plane: StartupControlPlaneBindingInput<'a>,
    /// Startup transport negotiation/security inputs.
    pub transport: RuntimeTransportStartupInput<'a>,
    /// Whether certified-mode validation is requested.
    pub certified_requested: bool,
    /// DCQ tier paths used by cert environment validation.
    pub cert_paths: &'a [&'a Path],
    /// Optional selected cert profile.
    pub cert_profile: Option<&'a StorageProfile>,
    /// Selected cert profile id for source-of-truth validation in certified runs.
    pub cert_profile_id: Option<&'a str>,
    /// Directory that contains `dcq_storage_profiles.v*.json` files.
    pub cert_profiles_dir: Option<&'a Path>,
    /// Optional observed probe IDs for cert validation.
    pub observed_probe_ids: Option<&'a [String]>,
    /// Baseline non-environment gates status for cert evaluation.
    pub cert_all_gates_passed: bool,
    /// Number of DCQ-enabled partitions in this runtime.
    pub cert_dcq_enabled_partitions: usize,
    /// Whether runtime OS family is Windows.
    pub cert_os_is_windows: bool,
    /// Whether runtime is detected as WSL2.
    pub cert_is_wsl2: bool,
    /// Whether durable-ack attestation is valid.
    pub cert_durable_ack_attestation_valid: bool,
    /// Whether dual-DC archival gate is ready.
    pub cert_dual_dc_archival_ready: bool,
    /// Whether replay index gate is ready.
    pub cert_replay_index_ready: bool,
    /// Whether Windows crash coverage gate is ready.
    pub cert_windows_crash_coverage_ready: bool,
    /// Whether shared-vCPU profile is active.
    pub cert_shared_vcpu_profile: bool,
    /// Optional cert claim-scope override.
    pub cert_claim_scope_override: Option<String>,
    /// Scheduler thresholds for startup mode decision.
    pub scheduler_thresholds: SchedulerThresholds,
    /// Scheduler signals snapshot for startup mode decision.
    pub scheduler_signals: SchedulerSignals,
    /// Pending maintenance-role work snapshot at startup.
    pub maintenance_requests: SchedulerMaintenanceRequests,
}

/// One partition input for startup retention-feasibility checks.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RuntimeRetentionPartitionInput {
    /// Expected peak ingest bytes/sec for this partition.
    pub expected_peak_ingest_bytes_per_sec: u64,
    /// Optional per-partition retention target seconds.
    ///
    /// When absent, startup uses selected profile default `retention_target_s`.
    pub retention_target_s: Option<u64>,
    /// Optional per-partition retention safety factor.
    ///
    /// When absent, startup uses selected profile default `retention_safety_factor`.
    pub retention_safety_factor: Option<f64>,
}

/// Runtime startup attestation for certified bare-metal CPU isolation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeCpuIsolationEnforcement {
    /// Append thread affinity/cpuset policy was applied and verified.
    pub append_thread_cpu_affinity_enforced: bool,
    /// Barrier thread affinity/cpuset policy was applied and verified.
    pub barrier_thread_cpu_affinity_enforced: bool,
    /// Background-agent affinity/cpuset policy was applied and verified.
    pub background_agents_cpu_affinity_enforced: bool,
    /// NUMA policy was applied and verified.
    pub numa_policy_enforced: bool,
    /// Append thread RT scheduler class (`SCHED_FIFO`) was applied and verified.
    pub append_thread_sched_fifo_enforced: bool,
    /// Barrier thread RT scheduler class (`SCHED_FIFO`) was applied and verified.
    pub barrier_thread_sched_fifo_enforced: bool,
    /// SMT sibling exclusion across append/barrier sets was verified.
    pub smt_sibling_exclusion_enforced: bool,
}

impl RuntimeCpuIsolationEnforcement {
    /// No CPU-isolation attestation present.
    pub const fn none() -> Self {
        Self {
            append_thread_cpu_affinity_enforced: false,
            barrier_thread_cpu_affinity_enforced: false,
            background_agents_cpu_affinity_enforced: false,
            numa_policy_enforced: false,
            append_thread_sched_fifo_enforced: false,
            barrier_thread_sched_fifo_enforced: false,
            smt_sibling_exclusion_enforced: false,
        }
    }

    /// Full CPU-isolation attestation present.
    pub const fn fully_enforced() -> Self {
        Self {
            append_thread_cpu_affinity_enforced: true,
            barrier_thread_cpu_affinity_enforced: true,
            background_agents_cpu_affinity_enforced: true,
            numa_policy_enforced: true,
            append_thread_sched_fifo_enforced: true,
            barrier_thread_sched_fifo_enforced: true,
            smt_sibling_exclusion_enforced: true,
        }
    }
}

/// Per-surface runtime startup attestation for certified DBN normalization policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeDbnSurfaceValidationInput<'a> {
    /// Stable surface identifier (for example `market`).
    pub surface_id: &'a str,
    /// Surface source kind label (`upstream_dbn`, `edge_normalized`, or `raw_capture`).
    pub source_kind: &'a str,
    /// Whether this surface is enabled for the active run.
    pub enabled: bool,
    /// Whether a DBN-first micro-kernel is available for this surface.
    pub micro_kernel_available: bool,
    /// Whether normalize-into-segment emission is bounded and allocation-free.
    pub bounded_no_allocation_emission: bool,
    /// Whether the selected kernel is bound to the active kernel pack/profile.
    pub kernel_pack_bound: bool,
    /// Whether the selected kernel identity hash is available and bound.
    pub kernel_identity_bound: bool,
    /// Whether every enabled rtype has a selected per-rtype kernel.
    pub rtype_kernel_coverage_complete: bool,
    /// Whether required DCQF13/DCQF14 hot-field coverage is attested.
    pub hot_field_coverage_complete: bool,
    /// Whether the selected kernel identity is bound to the tuning lock.
    pub tuning_lock_bound: bool,
}

/// Startup validation bundle for mandatory config/ingest startup gates.
#[allow(unpredictable_function_pointer_comparisons)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RuntimeStartupValidationInput<'a> {
    /// Transport capability retry window (seconds); must be > 0.
    pub transport_capability_retry_window_s: u64,
    /// IO-path policy controls.
    pub io_path_policy: IoPathPolicyInput<'a>,
    /// Active ingest lane mode.
    pub ingest_lane_mode: IngestLaneMode,
    /// Active ingest queue kind.
    pub ingest_queue_kind: IngestQueueKind,
    /// Whether barrier coordination is enabled.
    pub barrier_coordinator_enabled: bool,
    /// Barrier coordinator in-flight COMMIT barrier bound.
    pub barrier_coordinator_max_in_flight: u64,
    /// Optional lower bound for in-flight COMMIT barriers.
    pub barrier_coordinator_max_in_flight_min: Option<u64>,
    /// Optional upper bound for in-flight COMMIT barriers.
    pub barrier_coordinator_max_in_flight_max: Option<u64>,
    /// FastQueue configured capacity bytes (required when `ingest_lane_mode=no_bp`).
    pub fastqueue_capacity_bytes: Option<u64>,
    /// FastQueue ABI header queue-bytes value (required when `ingest_lane_mode=no_bp`).
    pub fastqueue_queue_bytes_header: Option<u64>,
    /// FastQueue configured max payload bytes (required when `ingest_lane_mode=no_bp`).
    pub fastqueue_max_payload_bytes: Option<u64>,
    /// FastQueue ABI block-alignment bytes (required when `ingest_lane_mode=no_bp`).
    pub fastqueue_block_alignment_bytes: Option<u64>,
    /// FastQueue ABI write-counter block bytes (required when `ingest_lane_mode=no_bp`).
    pub fastqueue_write_block_bytes: Option<u64>,
    /// FastQueue max record stride bytes for the configured payload bound.
    pub fastqueue_record_stride_bytes: Option<u64>,
    /// Adapter scratch capacity bytes (required when `ingest_lane_mode=no_bp`).
    pub fastqueue_adapter_scratch_bytes: Option<u64>,
    /// Raw-ingress sink capacity bytes (required when `ingest_lane_mode=no_bp`).
    pub fastqueue_sink_capacity_bytes: Option<u64>,
    /// Expected no-bp FastQueue ingest bytes/sec for capacity proof.
    pub fastqueue_expected_peak_ingest_bytes_per_sec: Option<u64>,
    /// Maximum tolerated no-bp durability-consumer stall window in microseconds.
    pub fastqueue_consumer_stall_budget_us: Option<u64>,
    /// Optional raw-tier root path for tier-filesystem policy enforcement.
    pub tier_root_raw: Option<&'a Path>,
    /// Optional normalized-candidate-log root path for tier-filesystem policy enforcement.
    pub tier_root_candidate: Option<&'a Path>,
    /// Optional quarantine-tier root path for tier-filesystem policy enforcement.
    pub tier_root_quarantine: Option<&'a Path>,
    /// Tier-root policy: raw and candidate must differ when true.
    pub tier_root_raw_candidate_must_differ: bool,
    /// Tier-root policy: quarantine may differ from candidate when true.
    pub tier_root_quarantine_may_differ: bool,
    /// Whether segment-manifest path startup validation is enabled.
    pub segment_manifest_enabled: bool,
    /// Segment-manifest file path when manifest validation is enabled.
    pub segment_manifest_path: Option<&'a Path>,
    /// Partition directory used for segment-manifest same-filesystem validation.
    pub segment_manifest_partition_dir: Option<&'a Path>,
    /// Partition directory used for tuning-artifact path validation.
    pub tuning_partition_dir: Option<&'a Path>,
    /// Optional tuning-report path (validated when provided).
    pub tuning_report_path: Option<&'a Path>,
    /// Optional tuning-lock path (validated when provided).
    pub tuning_lock_path: Option<&'a Path>,
    /// Optional tuning-surface schema path (validated when provided).
    pub tuning_surface_schema_path: Option<&'a Path>,
    /// Partition keys bound to this runtime startup.
    pub partition_keys: &'a [String],
    /// Whether ingest queue contract validation succeeded.
    pub queue_contract_satisfied: bool,
    /// Whether disk-budget policy requires immediate hard-stop.
    pub disk_budget_hard_stop_required: bool,
    /// Startup retention-feasibility check enablement gate.
    pub retention_feasibility_check_enabled: bool,
    /// Aggregate usable bytes for retention feasibility comparison.
    pub retention_usable_bytes: u64,
    /// Partition retention-feasibility inputs.
    pub retention_partitions: &'a [RuntimeRetentionPartitionInput],
    /// Eligibility table must come from static JSON (mandatory fail-closed policy).
    pub eligibility_table_loaded_from_static_json: bool,
    /// Dynamic eligibility-table updates are forbidden.
    pub eligibility_dynamic_updates_enabled: bool,
    /// Runtime eligibility version pinning is forbidden.
    pub eligibility_runtime_version_pinning_enabled: bool,
    /// Whether append hot-path execution was detected on an async runtime worker.
    pub append_on_async_runtime_worker: bool,
    /// Whether durability barriers run on a dedicated thread.
    pub barrier_on_dedicated_thread: bool,
    /// Whether checksum execution runs on the dedicated barrier/checksum thread.
    pub checksum_on_dedicated_thread: bool,
    /// Whether durability I/O was detected on an async runtime worker.
    pub durability_io_on_async_runtime: bool,
    /// Whether append-thread seccomp filter installation+verification succeeded.
    ///
    /// Certified Linux runs require this to be true before ingest admission.
    pub append_seccomp_filter_installed_verified: bool,
    /// Whether Windows append-thread tracing/equivalent syscall guard verified.
    ///
    /// Certified Windows runs require this to be true before ingest admission.
    pub append_windows_syscall_guard_verified: bool,
    /// Whether runtime should attempt in-process seccomp install+verify when
    /// attestation is missing.
    ///
    /// This is startup-only control-plane work and MUST remain off hot paths.
    pub append_seccomp_filter_auto_install_attempt: bool,
    /// Optional startup hook that installs+verifies append-thread seccomp.
    ///
    /// When unset and `append_seccomp_filter_auto_install_attempt=true`, runtime
    /// uses the in-repo Linux installer.
    pub append_seccomp_filter_install_verifier: Option<AppendSeccompInstallVerifier>,
    /// Optional expected append-thread OS thread id for attestation binding.
    ///
    /// In certified startup with attested hot-path evidence, this must be the
    /// append thread id and must match both hot-path evidence and seccomp
    /// install+verify attestation ids.
    pub append_thread_tid: Option<u64>,
    /// Optional expected barrier-lane OS thread id for bg-IO residency audit.
    ///
    /// When `bg_io_cgroup_enabled=true`, runtime audits require this id to
    /// prove the barrier lane remains in the primary cgroup.
    pub barrier_thread_tid: Option<u64>,
    /// Optional expected durability-consumer OS thread ids for bg-IO residency
    /// audit.
    ///
    /// When `bg_io_cgroup_enabled=true`, runtime audits require at least one id
    /// and all listed durability-consumer lanes must remain in the primary
    /// cgroup.
    pub durability_consumer_thread_tids: &'a [u64],
    /// Optional writer commit-progress liveness timeout.
    ///
    /// When configured, runtime ingest gates must hard-stop when no commit
    /// progress is observed for longer than this timeout.
    pub writer_liveness_timeout: Option<Duration>,
    /// Configured runtime drift recheck cadence (seconds).
    ///
    /// Certified startup must fail closed unless this is fixed at 30s.
    pub runtime_drift_recheck_seconds: u64,
    /// Legacy startup diagnostics for append hot-path syscall observations.
    ///
    /// Runtime enforcement reads attested writer-lane evidence from
    /// `append_hot_path_evidence.json` when available; this field is the
    /// fallback evidence source when no artifact is present.
    pub append_hot_path_observed_syscalls: &'a [&'a str],
    /// Legacy startup diagnostics for append hot-path allocation observations.
    ///
    /// Runtime enforcement reads attested writer-lane evidence from
    /// `append_hot_path_evidence.json` when available; this field is the
    /// fallback evidence source when no artifact is present.
    pub append_hot_path_observed_alloc_count: u64,
    /// Legacy startup diagnostics for append hot-path lock observations.
    ///
    /// Runtime enforcement reads attested writer-lane evidence from
    /// `append_hot_path_evidence.json` when available; this field is the
    /// fallback evidence source when no artifact is present.
    pub append_hot_path_observed_lock_count: u64,
    /// Legacy startup diagnostics for append hot-path formatting/logging/tracing observations.
    ///
    /// Runtime enforcement reads attested writer-lane evidence from
    /// `append_hot_path_evidence.json` when available; this field is the
    /// fallback evidence source when no artifact is present.
    pub append_hot_path_observed_formatting_count: u64,
    /// Legacy startup diagnostics for append hot-path shared atomic RMW observations.
    ///
    /// Runtime enforcement reads attested writer-lane evidence from
    /// `append_hot_path_evidence.json` when available; this field is the
    /// fallback evidence source when no artifact is present.
    pub append_hot_path_observed_atomic_rmw_count: u64,
    /// Whether single-pass CRC32C is mandatory for this startup profile.
    pub require_single_pass_crc32c: bool,
    /// Startup-selected CRC32C kernel family for append dispatch.
    pub append_selected_crc_kernel_family: Option<CrcKernelFamily>,
    /// Normalized-candidate-log non-temporal store cutoff in bytes (`0` disables).
    pub streaming_store_cutoff_bytes: u32,
    /// Raw-tier non-temporal store cutoff in bytes (`0` disables).
    pub raw_streaming_store_cutoff_bytes: u32,
    /// Runtime attestation that enabled streaming-store paths install the
    /// required ordering-fence enforcement.
    pub append_streaming_store_runtime_verified: bool,
    /// Iteration count per size class for startup CRC32C throughput probe.
    pub crc32c_startup_benchmark_iterations: u32,
    /// Whether the runtime emits normalized records directly into reserved segment spans.
    pub normalize_into_segment: bool,
    /// Per-surface normalization attestations for all enabled ingest surfaces.
    pub dbn_surface_validation: &'a [RuntimeDbnSurfaceValidationInput<'a>],
    /// Bare-metal CPU-isolation + RT scheduling attestation from runtime startup.
    pub bare_metal_cpu_isolation_enforcement: RuntimeCpuIsolationEnforcement,
}

/// Runtime startup decision output.
#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeStartupDecision {
    /// Startup-fixed transport dispatch binding.
    pub transport_dispatch_binding: TransportDispatchBinding,
    /// Startup scheduler mode decision.
    pub scheduler_mode: SchedulerMode,
    /// Startup-selected maintenance role for the background agent lane.
    pub maintenance_role: Option<SchedulerMaintenanceRole>,
    /// Scrubber IO-priority runtime-gate decision observed during startup.
    pub scrub_ioprio_decision: Option<ScrubIoPriorityRuntimeDecision>,
    /// True when background-agent cgroup policy was applied at startup.
    pub background_io_cgroup_applied: bool,
    /// True when background-agent cgroup policy was unavailable and runtime degraded.
    pub background_io_cgroup_unavailable: bool,
    /// True when startup maintenance work was deferred by background budgets.
    pub background_io_budget_deferred: bool,
    /// Token-bucket state after startup maintenance gating.
    pub background_io_token_bucket_state: BackgroundIoTokenBucketState,
    /// Startup certification state evaluation.
    pub cert_evaluation: CertEvaluation,
    /// Deterministic control-loop outputs resolved for this startup snapshot.
    pub control_loop_output: RuntimeControlLoopOutput,
    /// One startup trace event for control-loop decision reporting.
    pub control_loop_trace_event: SchedulerDecisionTrace,
    /// Startup recovery hint/audit counters.
    pub startup_recovery_audit: RuntimeStartupRecoveryAudit,
}

/// Startup recovery hint/audit counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuntimeStartupRecoveryAudit {
    /// Number of startup recovery hint conflicts rejected against scan truth.
    pub hint_conflicts_total: u64,
    /// Number of startup recovery degraded-hint observations.
    pub degraded_hints_total: u64,
    /// Startup scrub backlog bytes derived from sealed segments vs scrub ledger.
    pub scrub_backlog_bytes_total: u64,
    /// Startup sealed segments missing matching scrub-ledger entries.
    pub scrub_unscrubbed_segments_total: u64,
    /// Partitions that entered `PAUSED_SCRUB_INFEASIBLE` startup decision.
    pub scrub_startup_paused_partitions_total: u64,
}
