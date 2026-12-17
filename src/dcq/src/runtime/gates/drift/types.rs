use super::*;

/// Deterministic shared-vCPU control-loop outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeControlLoopOutput {
    /// Resolved append-unit maximum delay.
    pub commit_max_delay_us_resolved: u64,
    /// Resolved append-unit max records.
    pub commit_max_records_resolved: u64,
    /// Resolved durability batch size cap.
    pub max_uncommitted_bytes_resolved: u64,
    /// Resolved durability batch delay cap.
    pub durability_max_delay_us_resolved: u64,
    /// Effective writeback rate ceiling for this control snapshot.
    pub writeback_max_bytes_per_sec_effective: u64,
    /// Oscillation guard mode state.
    pub oscillation_mode: bool,
    /// Admission pause guard while dirty-headroom coupling cannot be satisfied.
    pub pause_admissions: bool,
}

/// Runtime drift tick input bundle for scheduler and certification rechecks.
pub struct RuntimeDriftTickInput<'a> {
    /// Whether certified-mode validation is requested.
    pub certified_requested: bool,
    /// DCQ tier paths used by cert environment validation.
    pub cert_paths: &'a [&'a Path],
    /// Optional selected cert profile.
    pub cert_profile: Option<&'a StorageProfile>,
    /// Selected cert profile id (startup/runtime source-of-truth metadata).
    pub cert_profile_id: Option<&'a str>,
    /// Directory containing `dcq_storage_profiles.v*.json` source-of-truth files.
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
    /// Scheduler thresholds for this control period.
    pub scheduler_thresholds: SchedulerThresholds,
    /// Scheduler signals snapshot for this control period.
    pub scheduler_signals: SchedulerSignals,
    /// Pending maintenance-role work snapshot for this control tick.
    pub maintenance_requests: SchedulerMaintenanceRequests,
    /// Legacy drift diagnostics for append hot-path syscall observations.
    ///
    /// Runtime enforcement reads attested writer-lane evidence from
    /// `append_hot_path_evidence.json` when available; this field is the
    /// fallback evidence source when no artifact is present.
    pub append_hot_path_observed_syscalls: &'a [&'a str],
    /// Legacy drift diagnostics for append hot-path allocation observations.
    ///
    /// Runtime enforcement reads attested writer-lane evidence from
    /// `append_hot_path_evidence.json` when available; this field is the
    /// fallback evidence source when no artifact is present.
    pub append_hot_path_observed_alloc_count: u64,
    /// Legacy drift diagnostics for append hot-path lock observations.
    ///
    /// Runtime enforcement reads attested writer-lane evidence from
    /// `append_hot_path_evidence.json` when available; this field is the
    /// fallback evidence source when no artifact is present.
    pub append_hot_path_observed_lock_count: u64,
    /// Legacy drift diagnostics for append hot-path formatting/logging/tracing observations.
    ///
    /// Runtime enforcement reads attested writer-lane evidence from
    /// `append_hot_path_evidence.json` when available; this field is the
    /// fallback evidence source when no artifact is present.
    pub append_hot_path_observed_formatting_count: u64,
    /// Legacy drift diagnostics for append hot-path shared atomic RMW observations.
    ///
    /// Runtime enforcement reads attested writer-lane evidence from
    /// `append_hot_path_evidence.json` when available; this field is the
    /// fallback evidence source when no artifact is present.
    pub append_hot_path_observed_atomic_rmw_count: u64,
    /// Configured runtime drift recheck cadence in seconds.
    pub runtime_drift_recheck_seconds: u64,
    /// Last successful drift recheck timestamp in seconds.
    pub last_drift_check_seconds: u64,
    /// Current monotonic timestamp in seconds.
    pub now_seconds: u64,
    /// Optional runtime redundancy status gate for this tick.
    pub redundancy_status: Option<RuntimeRedundancyStatusInput<'a>>,
    /// Optional transport epoch renegotiation gate for this tick.
    pub transport_epoch: Option<RuntimeTransportEpochInput<'a>>,
    /// Optional runtime prune-authority gate for this tick.
    pub prune_gate: Option<RuntimePruneGateInput<'a>>,
}

/// Runtime drift tick decision output.
#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeDriftTickDecision {
    /// Scheduler mode for this control period.
    pub scheduler_mode: SchedulerMode,
    /// Selected maintenance role for this control period.
    pub maintenance_role: Option<SchedulerMaintenanceRole>,
    /// Scrubber IO-priority runtime-gate decision observed for this tick.
    pub scrub_ioprio_decision: Option<ScrubIoPriorityRuntimeDecision>,
    /// True when maintenance work was deferred by background budgets.
    pub background_io_budget_deferred: bool,
    /// Token-bucket state after this drift tick.
    pub background_io_token_bucket_state: BackgroundIoTokenBucketState,
    /// Whether a cert drift recheck was executed this tick.
    pub drift_recheck_due: bool,
    /// Next drift-check timestamp anchor.
    pub next_last_drift_check_seconds: u64,
    /// Cert evaluation produced by this drift check when due.
    pub cert_evaluation: Option<CertEvaluation>,
    /// Latest accepted redundancy status epoch when gate is enabled.
    pub redundancy_status_epoch: Option<u64>,
    /// Transport epoch renegotiation action for this tick.
    pub transport_epoch_action: Option<TransportEpochAction>,
    /// Runtime prune-authority decision for this tick when enabled.
    pub prune_decision: Option<RuntimePruneGateDecision>,
    /// Deterministic control-loop outputs for this tick.
    pub control_loop_output: RuntimeControlLoopOutput,
    /// One decision-trace event for this tick.
    pub control_loop_trace_event: SchedulerDecisionTrace,
}
