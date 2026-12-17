use super::gates::{
    resolve_background_io_cgroup_audit_state, run_runtime_drift_tick_with_background_state,
    run_runtime_startup_with_partition_writer_locks, runtime_control_loop_output_to_json_value,
    scheduler_decision_trace_to_json_value, update_scheduler_transition_fields,
    RuntimeBackgroundIoCgroupAuditState,
};
use super::*;

#[derive(Debug, PartialEq, Eq)]
enum StartupState {
    Unstarted,
    Failed,
    Completed,
}

/// Runtime lifecycle controller that wires startup/drift/acceptance-cursor gates and
/// tier sequencing invariants into one production state machine.
#[derive(Debug)]
pub struct RuntimeLifecycleController {
    measured_storage: Option<crate::storage::BarrierTiming>,
    startup_state: StartupState,
    last_drift_check_seconds: u64,
    last_control_loop_tick_seconds: Option<u64>,
    #[cfg(target_os = "linux")]
    background_agent_lane_thread_id: Option<u32>,
    #[cfg(not(target_os = "linux"))]
    background_agent_lane_thread_id: Option<std::thread::ThreadId>,
    last_redundancy_status_epoch: u64,
    last_transport_epoch_action: Option<TransportEpochAction>,
    raw_committed: bool,
    normalized_data_committed: bool,
    replay_admission_committed: bool,
    latched_partition_profile: Option<LatchedPartitionProfile>,
    latest_acceptance_cursor: Option<AcceptanceCursorUpdate>,
    active_replay_control_epoch: u64,
    decision_trace_ring: SchedulerDecisionRing,
    latest_control_loop_output: Option<RuntimeControlLoopOutput>,
    background_io_token_bucket_state: BackgroundIoTokenBucketState,
    background_io_cgroup_audit_state: Option<RuntimeBackgroundIoCgroupAuditState>,
    control_loop_mode_state: RuntimeControlLoopModeState,
    partition_writer_locks: Vec<std::sync::Arc<PartitionWriterLock>>,
    lossless_capture: bool,
    writer_liveness_monitor: WriterLivenessMonitor,
}

impl Default for RuntimeLifecycleController {
    fn default() -> Self {
        Self::new(0)
    }
}

impl RuntimeLifecycleController {
    /// Pin the original startup lock for a background writer on this partition.
    #[cfg(target_os = "linux")]
    pub fn partition_writer_lock(
        &self,
        directory: &std::path::Path,
    ) -> Result<std::sync::Arc<PartitionWriterLock>> {
        let requested = directory.join(".writer.lock");
        let holder = self
            .partition_writer_locks
            .iter()
            .find(|lock| lock.path() == requested)
            .ok_or(DcqError::HardStop(
                "partition writer lock missing from startup",
            ))?;
        Ok(holder.clone())
    }

    /// Create a lifecycle controller with the initial drift-check anchor.
    pub fn new(last_drift_check_seconds: u64) -> Self {
        Self {
            measured_storage: None,
            startup_state: StartupState::Unstarted,
            last_drift_check_seconds,
            last_control_loop_tick_seconds: None,
            background_agent_lane_thread_id: None,
            last_redundancy_status_epoch: 0,
            last_transport_epoch_action: None,
            raw_committed: false,
            normalized_data_committed: false,
            replay_admission_committed: false,
            latched_partition_profile: None,
            latest_acceptance_cursor: None,
            active_replay_control_epoch: 0,
            decision_trace_ring: SchedulerDecisionRing::new(CONTROL_LOOP_TRACE_CAPACITY)
                .expect("control-loop trace capacity must be non-zero"),
            latest_control_loop_output: None,
            background_io_token_bucket_state: BackgroundIoTokenBucketState::default(),
            background_io_cgroup_audit_state: None,
            control_loop_mode_state: RuntimeControlLoopModeState::default(),
            partition_writer_locks: Vec::new(),
            lossless_capture: true,
            writer_liveness_monitor: WriterLivenessMonitor::new(None),
        }
    }

    /// Keep the admitted physical measurements for startup and subsequent scheduler evaluations.
    pub fn new_with_storage_timing(
        last_drift_check_seconds: u64,
        measured: Option<crate::storage::BarrierTiming>,
    ) -> Self {
        let mut controller = Self::new(last_drift_check_seconds);
        controller.measured_storage = measured;
        controller
    }

    /// Run startup lifecycle gates and mark runtime startup as completed.
    pub fn startup(&mut self, input: RuntimeStartupInput<'_>) -> Result<RuntimeStartupDecision> {
        self.startup_with_locked_check(input, |_| Ok(()))
    }

    /// Bind retained writer evidence to the original partition locks before
    /// the first startup recovery mutation. All other startup gates still run.
    pub fn startup_with_locked_check(
        &mut self,
        input: RuntimeStartupInput<'_>,
        check: impl FnOnce(&[PartitionWriterLock]) -> Result<()>,
    ) -> Result<RuntimeStartupDecision> {
        self.startup_state = StartupState::Failed;
        let writer_liveness_timeout = input.startup_validation.writer_liveness_timeout;
        let startup_validation = input.startup_validation;
        let cert_profile = input.cert_profile;
        let (mut decision, partition_writer_locks) =
            run_runtime_startup_with_partition_writer_locks(input, self.measured_storage, check)?;
        let previous_mode = self.decision_trace_ring.latest().map(|event| event.mode);
        update_scheduler_transition_fields(&mut decision.control_loop_trace_event, previous_mode);
        self.decision_trace_ring
            .push(decision.control_loop_trace_event.clone());
        self.latest_control_loop_output = Some(decision.control_loop_output);
        self.background_io_token_bucket_state = decision.background_io_token_bucket_state;
        self.background_io_cgroup_audit_state = if decision.background_io_cgroup_applied
            && !decision.background_io_cgroup_unavailable
        {
            resolve_background_io_cgroup_audit_state(startup_validation, cert_profile)?
        } else {
            None
        };
        self.control_loop_mode_state = RuntimeControlLoopModeState::default();
        self.partition_writer_locks = partition_writer_locks
            .into_iter()
            .map(std::sync::Arc::new)
            .collect();
        self.lossless_capture = true;
        self.writer_liveness_monitor = WriterLivenessMonitor::new(writer_liveness_timeout);
        self.last_control_loop_tick_seconds = None;
        self.background_agent_lane_thread_id = None;
        self.last_transport_epoch_action = None;
        self.active_replay_control_epoch = 0;
        self.startup_state = StartupState::Completed;
        Ok(decision)
    }

    /// Run one drift/scheduler lifecycle tick using the controller's drift anchor.
    pub fn drift_tick(
        &mut self,
        mut input: RuntimeDriftTickInput<'_>,
    ) -> Result<RuntimeDriftTickDecision> {
        if self.startup_state != StartupState::Completed {
            return Err(DcqError::FailClosed(
                "runtime startup must complete before drift ticks",
            ));
        }
        input.last_drift_check_seconds = self.last_drift_check_seconds;
        if let Some(mut redundancy) = input.redundancy_status {
            redundancy.last_applied_epoch = self.last_redundancy_status_epoch;
            input.redundancy_status = Some(redundancy);
        }
        self.enforce_shared_vcpu_single_background_agent_lane(
            input.certified_requested,
            input.cert_shared_vcpu_profile,
        )?;
        validate_runtime_control_loop_tick_cadence(
            input.certified_requested,
            input.cert_shared_vcpu_profile,
            self.last_control_loop_tick_seconds,
            input.now_seconds,
        )?;
        let now_seconds = input.now_seconds;
        let mut decision = run_runtime_drift_tick_with_background_state(
            input,
            self.background_io_token_bucket_state,
            self.background_io_cgroup_audit_state.as_ref(),
            self.measured_storage,
            &mut self.control_loop_mode_state,
        )?;
        let previous_mode = self.decision_trace_ring.latest().map(|event| event.mode);
        update_scheduler_transition_fields(&mut decision.control_loop_trace_event, previous_mode);
        self.decision_trace_ring
            .push(decision.control_loop_trace_event.clone());
        self.latest_control_loop_output = Some(decision.control_loop_output);
        self.last_drift_check_seconds = decision.next_last_drift_check_seconds;
        self.last_control_loop_tick_seconds = Some(now_seconds);
        self.background_io_token_bucket_state = decision.background_io_token_bucket_state;
        if let Some(epoch) = decision.redundancy_status_epoch {
            self.last_redundancy_status_epoch = epoch;
        }
        if let Some(transport_epoch_action) = decision.transport_epoch_action {
            self.last_transport_epoch_action = Some(transport_epoch_action);
        }
        Ok(decision)
    }

    fn enforce_shared_vcpu_single_background_agent_lane(
        &mut self,
        certified_requested: bool,
        cert_shared_vcpu_profile: bool,
    ) -> Result<()> {
        if !(certified_requested && cert_shared_vcpu_profile) {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        let lane_thread_id = super::gates::runtime_current_thread_id();
        // A process ID cannot detect a hop between threads in one process.
        #[cfg(not(target_os = "linux"))]
        let lane_thread_id = std::thread::current().id();
        if let Some(expected_lane_thread_id) = self.background_agent_lane_thread_id {
            if expected_lane_thread_id != lane_thread_id {
                return Err(DcqError::FailClosed(
                    "certified shared-vcpu background-agent lane thread id mismatch",
                ));
            }
            return Ok(());
        }
        self.background_agent_lane_thread_id = Some(lane_thread_id);
        Ok(())
    }

    fn enforce_transport_epoch_processing_gate(&self) -> Result<()> {
        if matches!(
            self.last_transport_epoch_action,
            Some(TransportEpochAction::PauseRetry { .. })
        ) {
            return Err(DcqError::FailClosed(
                "transport capability epoch renegotiation in progress; publish/ACK processing paused",
            ));
        }
        Ok(())
    }

    fn append_version_pin_incident(
        ledger_path: &Path,
        identity: &DcqIdentity,
        detail: &'static str,
    ) -> Result<()> {
        append_incident_ledger_entry(
            ledger_path,
            IncidentLedgerAppendInput {
                node_id: identity.node_id.as_str(),
                subject: identity.subject.as_str(),
                payload_lineage_id: identity.payload_lineage_id.as_str(),
                normalization_profile_id: identity.normalization_profile_id.as_str(),
                segment_id: None,
                reason: IncidentLedgerReason::ValidationFailure,
                detail,
                expected_seq: None,
                observed_seq: None,
                recovery_state: IncidentRecoveryState::OperatorRequired,
                invalid_segment: false,
                related_ledger_id: None,
            },
        )?;
        Ok(())
    }

    fn enforce_or_latch_partition_profile(
        &mut self,
        identity: &DcqIdentity,
        source_kind: SourceKind,
        profile_resolved: bool,
        ledger_path: &Path,
    ) -> Result<()> {
        if let Err(err) = validate_latched_profile_resolution(profile_resolved) {
            Self::append_version_pin_incident(
                ledger_path,
                identity,
                "VERSION_PIN_RESOLUTION_FAILED",
            )?;
            return Err(err);
        }
        if let Some(latched) = self.latched_partition_profile.as_ref() {
            if let Err(err) = validate_latched_partition_profile(latched, identity, source_kind) {
                Self::append_version_pin_incident(
                    ledger_path,
                    identity,
                    "VERSION_PIN_MISMATCH_WITHOUT_PARTITION_ROLL",
                )?;
                return Err(err);
            }
            return Ok(());
        }
        self.latched_partition_profile = Some(latch_partition_profile(identity, source_kind));
        Ok(())
    }

    fn validate_raw_commit_contracts(
        &mut self,
        identity: &DcqIdentity,
        source_kind: SourceKind,
        profile_resolved: bool,
        ledger_path: &Path,
    ) -> Result<()> {
        self.check_startup_failure()?;
        self.enforce_or_latch_partition_profile(
            identity,
            source_kind,
            profile_resolved,
            ledger_path,
        )?;
        validate_tier_record_kind(DcqKind::Raw, RecordKind::RawCapture)?;
        let payload_identity_hash = [0u8; 32];
        validate_raw_tier_append_record(RecordKind::RawCapture, &payload_identity_hash)?;
        validate_raw_tier_committed_only_visibility(true)?;
        validate_raw_tier_recovery_only(false)?;
        Ok(())
    }

    /// Record one committed raw capture append and enforce raw-tier invariants.
    pub fn record_raw_commit(
        &mut self,
        identity: &DcqIdentity,
        source_kind: SourceKind,
        profile_resolved: bool,
        ledger_path: &Path,
    ) -> Result<()> {
        self.validate_raw_commit_contracts(identity, source_kind, profile_resolved, ledger_path)?;
        self.writer_liveness_monitor.mark_progress();
        self.raw_committed = true;
        Ok(())
    }

    /// Durably commit one staged raw capture payload and then apply raw-tier lifecycle gates.
    pub fn record_raw_commit_with_durability(
        &mut self,
        sink: &mut RuntimeRawCaptureSink,
        durability: &mut RuntimeDurabilityAppender,
        identity: &DcqIdentity,
        source_kind: SourceKind,
        profile_resolved: bool,
        ledger_path: &Path,
    ) -> Result<RuntimeDurabilityCommit> {
        self.validate_raw_commit_contracts(identity, source_kind, profile_resolved, ledger_path)?;
        let commit = durability.commit_staged_raw(sink)?;
        self.writer_liveness_monitor.mark_progress();
        self.raw_committed = true;
        Ok(commit)
    }

    /// Record a normalization attempt and enforce raw-before-normalize plus
    /// eligibility/header-only/`ts_event` runtime policy.
    pub fn record_normalization_attempt(
        &mut self,
        input: RuntimeNormalizationInput<'_>,
    ) -> Result<EligibilityVerdict> {
        validate_raw_before_normalize(self.raw_committed, true)?;
        validate_tier_record_kind(DcqKind::Candidate, RecordKind::NormalizedDbn)?;
        validate_raw_excluded_from_replay_payload(RecordKind::NormalizedDbn)?;
        let rule = input.eligibility_table.rule(input.surface, input.rtype)?;
        let header_only =
            resolve_header_only_eligibility(input.eligibility_table, input.surface, input.rtype)?;
        enforce_header_only_fast_path(header_only, input.payload_parsing_invoked)?;
        enforce_eligibility_hot_path_policy(
            rule,
            input.payload_parsing_invoked,
            input.on_hot_path,
        )?;
        let verdict = evaluate_ts_event_eligibility(rule, input.ts_event);
        if verdict == EligibilityVerdict::ReplayEligible {
            self.normalized_data_committed = true;
        }
        Ok(verdict)
    }

    fn compute_replay_admission_commit_outcome(
        &self,
        coalescer: &mut ReplayAdmissionCoalescer,
        range: TerminalRange,
        now_us: u64,
        certified: bool,
    ) -> Result<ReplayAdmissionEmitOutcome> {
        validate_replay_admission_append_order(self.normalized_data_committed, true)?;
        validate_tier_record_kind(DcqKind::Candidate, RecordKind::ReplayAdmitRange)?;
        validate_raw_excluded_from_replay_payload(RecordKind::ReplayAdmitRange)?;
        coalescer.register_terminal_range(ReplayAdmissionLane::BackgroundAgent, range)?;
        let outcome =
            coalescer.emit_ready_ranges(ReplayAdmissionLane::BackgroundAgent, now_us, certified)?;
        if outcome.emitted.is_empty() {
            return Err(DcqError::FailClosed(
                "replay_admission commit requires emitted replay admission/exclusion metadata",
            ));
        }
        Ok(outcome)
    }

    /// Record committed replay_admission metadata and enforce replay_admission ordering plus
    /// bounded background-lane coalescer policy.
    pub fn record_replay_admission_commit(
        &mut self,
        coalescer: &mut ReplayAdmissionCoalescer,
        range: TerminalRange,
        now_us: u64,
        certified: bool,
    ) -> Result<ReplayAdmissionEmitOutcome> {
        let outcome =
            self.compute_replay_admission_commit_outcome(coalescer, range, now_us, certified)?;
        self.writer_liveness_monitor.mark_progress();
        self.replay_admission_committed = true;
        Ok(outcome)
    }

    /// Durably commit emitted replay_admission metadata and then apply replay_admission lifecycle gates.
    pub fn record_replay_admission_commit_with_durability(
        &mut self,
        coalescer: &mut ReplayAdmissionCoalescer,
        range: TerminalRange,
        now_us: u64,
        certified: bool,
        durability: &mut RuntimeDurabilityAppender,
    ) -> Result<ReplayAdmissionEmitOutcome> {
        let outcome =
            self.compute_replay_admission_commit_outcome(coalescer, range, now_us, certified)?;
        durability.commit_replay_admission_metadata(&outcome.emitted)?;
        self.writer_liveness_monitor.mark_progress();
        self.replay_admission_committed = true;
        Ok(outcome)
    }

    /// Validate publish eligibility from committed replay_admission progress.
    pub fn validate_publish_gate(&self, publish_attempted: bool) -> Result<()> {
        validate_publish_requires_replay_admission(
            publish_attempted,
            self.replay_admission_committed,
        )
    }

    fn check_startup_failure(&self) -> Result<()> {
        if self.startup_state == StartupState::Failed {
            return Err(DcqError::FailClosed("ingress blocked after failed startup"));
        }
        Ok(())
    }

    fn enforce_ingest_admission_pause(&self) -> Result<()> {
        self.check_startup_failure()?;
        if self
            .latest_control_loop_output
            .is_some_and(|output| output.pause_admissions)
        {
            return Err(DcqError::InvalidState(
                "ingest admissions paused by dirty-headroom scheduler guard",
            ));
        }
        Ok(())
    }

    /// Run no-bp ingest incident gate and update lifecycle lossless state.
    pub fn no_bp_ingest_gate(
        &mut self,
        mut input: RuntimeNoBpIngestInput<'_>,
    ) -> Result<RuntimeIngestDecision> {
        self.enforce_ingest_admission_pause()?;
        self.writer_liveness_monitor.check()?;
        input.lossless_before = self.lossless_capture;
        let decision = run_runtime_no_bp_ingest_gate(input)?;
        self.lossless_capture = decision.lossless_after;
        Ok(decision)
    }

    /// Run bp ingest incident gate and update lifecycle lossless state.
    pub fn bp_ingest_gate(
        &mut self,
        mut input: RuntimeBpIngestInput<'_>,
    ) -> Result<RuntimeIngestDecision> {
        self.enforce_ingest_admission_pause()?;
        self.writer_liveness_monitor.check()?;
        input.lossless_before = self.lossless_capture;
        let decision = run_runtime_bp_ingest_gate(input)?;
        self.lossless_capture = decision.lossless_after;
        Ok(decision)
    }

    /// Run publisher send/retry runtime gate.
    pub fn publisher_send_gate(
        &self,
        input: RuntimePublisherSendInput<'_>,
        tailer_io: RuntimePublisherTailerIoInput<'_>,
    ) -> Result<RuntimePublisherSendDecision> {
        if self.startup_state != StartupState::Completed {
            return Err(DcqError::FailClosed(
                "runtime startup must complete before publisher send gate",
            ));
        }
        self.enforce_transport_epoch_processing_gate()?;
        run_runtime_publisher_tailer_io_gate(tailer_io)?;
        self.validate_publish_gate(true)?;
        run_runtime_publisher_send_gate(input)
    }

    /// Run acceptance cursor auth/monotonic/replay lifecycle gate.
    ///
    /// Publish eligibility is enforced before any acceptance-cursor-driven replay gate.
    pub fn acceptance_cursor_gate(
        &mut self,
        input: RuntimeAcceptanceCursorInput<'_>,
        tailer_io: RuntimePublisherTailerIoInput<'_>,
    ) -> Result<RuntimeAcceptanceCursorDecision> {
        if self.startup_state != StartupState::Completed {
            return Err(DcqError::FailClosed(
                "runtime startup must complete before acceptance-cursor gates",
            ));
        }
        self.enforce_transport_epoch_processing_gate()?;
        run_runtime_publisher_tailer_io_gate(tailer_io)?;
        self.validate_publish_gate(true)?;
        let candidate_update = input.candidate_update.clone();
        let decision = run_runtime_acceptance_cursor_gate(input)?;
        if decision.auth_decision == AcceptanceCursorAuthDecision::Accept
            && matches!(
                decision.update_decision,
                Some(
                    AcceptanceCursorUpdateDecision::Advance | AcceptanceCursorUpdateDecision::Noop
                )
            )
        {
            self.latest_acceptance_cursor = Some(candidate_update);
        }
        Ok(decision)
    }

    /// Run replay-control ownership-fence lifecycle gate and persist accepted
    /// replay-control epoch updates.
    pub fn replay_control_gate(
        &mut self,
        mut input: RuntimeReplayControlInput<'_>,
    ) -> Result<RuntimeReplayControlDecision> {
        if self.startup_state != StartupState::Completed {
            return Err(DcqError::FailClosed(
                "runtime startup must complete before replay-control gate",
            ));
        }
        input.active_replay_control_epoch = self.active_replay_control_epoch;
        let decision = run_runtime_replay_control_gate(input)?;
        if decision.accepted {
            self.active_replay_control_epoch = decision.effective_replay_control_epoch;
        }
        Ok(decision)
    }

    /// Last successful drift-check anchor managed by the lifecycle controller.
    pub fn last_drift_check_seconds(&self) -> u64 {
        self.last_drift_check_seconds
    }

    /// Latest accepted downstream acceptance cursor observed by lifecycle gating.
    pub fn latest_acceptance_cursor(&self) -> Option<&AcceptanceCursorUpdate> {
        self.latest_acceptance_cursor.as_ref()
    }

    /// Current lifecycle replay-control epoch.
    pub fn active_replay_control_epoch(&self) -> u64 {
        self.active_replay_control_epoch
    }

    /// Snapshot the fixed-size scheduler decision trace ring.
    pub fn control_loop_trace_snapshot(&self) -> Vec<SchedulerDecisionTrace> {
        self.decision_trace_ring.snapshot()
    }

    /// Latest resolved shared-vCPU control-loop output snapshot.
    pub fn latest_control_loop_output(&self) -> Option<RuntimeControlLoopOutput> {
        self.latest_control_loop_output
    }

    /// Current lifecycle lossless-capture state.
    pub fn lossless_capture(&self) -> bool {
        self.lossless_capture
    }

    /// Emit control-loop trace/output fields into the tuning report artifact map.
    pub fn emit_control_loop_trace_to_tuning_report(&self, report: &mut TuningReport) {
        let trace = self
            .control_loop_trace_snapshot()
            .into_iter()
            .map(scheduler_decision_trace_to_json_value)
            .collect::<Vec<_>>();
        report.extra.insert(
            "scheduler_control_loop_decision_trace_v1".to_string(),
            Value::Array(trace),
        );

        if let Some(output) = self.latest_control_loop_output {
            report.extra.insert(
                "scheduler_control_loop_outputs_v1".to_string(),
                runtime_control_loop_output_to_json_value(output),
            );
        }

        let io_uring_setup_flags_effective = snapshot_io_uring_setup_flags_observations()
            .into_iter()
            .map(|observation| {
                let mut value = Map::new();
                value.insert(
                    "storage_key".to_string(),
                    Value::from(observation.storage_key),
                );
                value.insert(
                    "effective_flags_mask".to_string(),
                    Value::from(observation.effective_flags_mask),
                );
                value.insert(
                    "required_flags_mask".to_string(),
                    Value::from(observation.required_flags_mask),
                );
                value.insert(
                    "optional_flags_requested_mask".to_string(),
                    Value::from(observation.optional_flags_requested_mask),
                );
                value.insert(
                    "optional_flags_enabled_mask".to_string(),
                    Value::from(observation.optional_flags_enabled_mask),
                );
                value.insert(
                    "optional_flags_missing_mask".to_string(),
                    Value::from(observation.optional_flags_missing_mask),
                );
                value.insert(
                    "optional_downgraded".to_string(),
                    Value::from(observation.optional_downgraded),
                );
                Value::Object(value)
            })
            .collect::<Vec<_>>();
        if !io_uring_setup_flags_effective.is_empty() {
            report.extra.insert(
                "io_uring_setup_flags_effective".to_string(),
                Value::Array(io_uring_setup_flags_effective),
            );
        }
    }
}

fn validate_runtime_control_loop_tick_cadence(
    certified_requested: bool,
    shared_vcpu_profile: bool,
    last_tick_seconds: Option<u64>,
    now_seconds: u64,
) -> Result<()> {
    if !certified_requested || !shared_vcpu_profile {
        return Ok(());
    }
    let Some(last_tick_seconds) = last_tick_seconds else {
        return Ok(());
    };
    let elapsed = now_seconds
        .checked_sub(last_tick_seconds)
        .ok_or(DcqError::FailClosed(
            "runtime control loop monotonic clock regression detected",
        ))?;
    if elapsed != CERTIFIED_SHARED_VCPU_CONTROL_LOOP_MAX_TICK_GAP_SECONDS {
        return Err(DcqError::FailClosed(
            "certified shared-vcpu control-loop cadence miss detected",
        ));
    }
    Ok(())
}
