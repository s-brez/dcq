use super::*;

/// Execute one runtime drift/scheduler control tick.
///
/// Scheduler mode is evaluated on every tick. Cert environment revalidation is
/// executed only when the fixed drift cadence is due.
pub fn run_runtime_drift_tick(
    input: RuntimeDriftTickInput<'_>,
) -> Result<RuntimeDriftTickDecision> {
    let mut control_loop_mode_state = RuntimeControlLoopModeState::default();
    run_runtime_drift_tick_with_background_state(
        input,
        BackgroundIoTokenBucketState::default(),
        None,
        None,
        &mut control_loop_mode_state,
    )
}

pub(crate) fn run_runtime_drift_tick_with_background_state(
    input: RuntimeDriftTickInput<'_>,
    background_io_token_bucket_state: BackgroundIoTokenBucketState,
    cgroup_audit_state: Option<&RuntimeBackgroundIoCgroupAuditState>,
    measured: Option<crate::storage::BarrierTiming>,
    control_loop_mode_state: &mut RuntimeControlLoopModeState,
) -> Result<RuntimeDriftTickDecision> {
    let cert_profile = require_certified_profile(input.certified_requested, input.cert_profile)?;
    let background_io_policy = resolve_background_io_policy(cert_profile)?;
    if let Some(audit_state) = cgroup_audit_state {
        audit_drift_non_background_cgroup_residency(audit_state, input.certified_requested)?;
    }
    let allow_shared_vcpu_wake_syscalls = resolve_append_wake_syscalls_required_by_wait_profile(
        input.cert_shared_vcpu_profile,
        cert_profile,
    )?;
    validate_runtime_drift_recheck_seconds(input.runtime_drift_recheck_seconds)?;
    let hot_path_evidence = resolve_append_hot_path_evidence(
        input.certified_requested && input.cert_profile.is_some() && input.cert_all_gates_passed,
        input.cert_paths,
        input.append_hot_path_observed_syscalls,
        input.append_hot_path_observed_alloc_count,
        input.append_hot_path_observed_lock_count,
        input.append_hot_path_observed_formatting_count,
        input.append_hot_path_observed_atomic_rmw_count,
    )?;
    let observed_syscalls: Vec<&str> = hot_path_evidence
        .observed_syscalls
        .iter()
        .map(String::as_str)
        .collect();
    enforce_hot_path_policy(
        input.certified_requested,
        true,
        allow_shared_vcpu_wake_syscalls,
        &observed_syscalls,
        HotPathObservationCounts {
            observed_alloc_count: hot_path_evidence.observed_alloc_count,
            observed_lock_count: hot_path_evidence.observed_lock_count,
            observed_formatting_count: hot_path_evidence.observed_formatting_count,
            observed_atomic_rmw_count: hot_path_evidence.observed_atomic_rmw_count,
        },
    )?;
    let cpu_signals_unavailable =
        cpu_signals_unavailable(input.cert_shared_vcpu_profile, input.scheduler_signals);
    let scheduler_signal_blind =
        scheduler_signal_blind(input.cert_shared_vcpu_profile, input.scheduler_signals);
    let scheduler_mode = evaluate_scheduler_mode(
        input.certified_requested && input.cert_shared_vcpu_profile,
        input.scheduler_thresholds,
        input.scheduler_signals,
    )?;
    let flush_floor_p99_us = resolve_runtime_control_loop_flush_floor_p99_us(
        input.cert_shared_vcpu_profile,
        input.cert_paths,
    );
    let control_loop_output = resolve_runtime_control_loop_output(
        cert_profile,
        scheduler_mode,
        input.cert_shared_vcpu_profile,
        input.scheduler_thresholds,
        input.scheduler_signals,
        StorageTimingInput {
            flush_floor_p99_us,
            measured,
        },
        control_loop_mode_state,
    )?;
    let maintenance_role = select_scheduler_maintenance_role(SchedulerMaintenanceInput {
        cpu_signals_unavailable,
        scheduler_signal_blind,
        psi_threshold_exceeded: input.cert_shared_vcpu_profile
            && scheduler_psi_threshold_exceeded(
                input.scheduler_thresholds,
                input.scheduler_signals,
            ),
        requests: input.maintenance_requests,
    });
    let (maintenance_role, background_io_budget_deferred, background_io_token_bucket_state) =
        gate_background_maintenance_role(
            maintenance_role,
            background_io_policy.as_ref(),
            input.scheduler_thresholds,
            input.scheduler_signals,
            input.now_seconds,
            background_io_token_bucket_state,
        )?;
    let scrub_ioprio_decision = evaluate_runtime_scrub_ioprio_gate()?;
    let control_loop_trace_event = build_scheduler_decision_trace_event(
        input.now_seconds.saturating_mul(1_000_000_000),
        scheduler_mode,
        match scheduler_mode {
            SchedulerMode::Normal => "drift_normal",
            SchedulerMode::Degraded => "drift_degraded",
            SchedulerMode::Recovery => "drift_recovery",
        },
        maintenance_role,
        input.scheduler_signals,
        SchedulerSignalState {
            cpu_signals_unavailable,
            scheduler_signal_blind,
        },
        control_loop_output,
    );
    let redundancy_status_epoch = if let Some(redundancy) = input.redundancy_status {
        Some(evaluate_runtime_redundancy_status(redundancy)?)
    } else {
        None
    };
    let transport_epoch_action = if let Some(transport) = input.transport_epoch {
        Some(evaluate_runtime_transport_epoch(transport)?)
    } else {
        None
    };
    let prune_decision = if let Some(prune_gate) = input.prune_gate {
        Some(run_runtime_prune_gate(prune_gate)?)
    } else {
        None
    };
    let mut tuning_reasons = Vec::new();
    append_runtime_tuning_lock_reasons(
        input.certified_requested,
        input.cert_paths,
        input.observed_probe_ids,
        &mut tuning_reasons,
    )?;
    append_runtime_minor_fault_budget_reasons(
        input.certified_requested,
        input.cert_paths,
        cert_profile,
        &mut tuning_reasons,
    )?;
    if let Err(err) = validate_certified_environment_reasons(
        input.certified_requested,
        input.cert_shared_vcpu_profile,
        cpu_signals_unavailable,
        &tuning_reasons,
    ) {
        let cert_evaluation = evaluate_cert_state(CertEvaluationInput {
            all_gates_passed: input.cert_all_gates_passed,
            reasons: tuning_reasons.clone(),
            dcq_enabled_partitions: input.cert_dcq_enabled_partitions,
            os_is_windows: input.cert_os_is_windows,
            is_wsl2: input.cert_is_wsl2,
            durable_ack_attestation_valid: input.cert_durable_ack_attestation_valid,
            dual_dc_archival_ready: input.cert_dual_dc_archival_ready,
            replay_index_ready: input.cert_replay_index_ready,
            windows_crash_coverage_ready: input.cert_windows_crash_coverage_ready,
            shared_vcpu_profile: input.cert_shared_vcpu_profile,
            cpu_signals_unavailable,
            claim_scope_override: input.cert_claim_scope_override.clone(),
        })?;
        record_runtime_cert_gate_failure(
            input.certified_requested,
            input.cert_paths,
            &[],
            "edge-unknown",
            "drift_tuning_precheck",
            &cert_evaluation,
        )?;
        return Err(err);
    }
    let drift_recheck_due = resolve_runtime_drift_recheck_due(
        input.certified_requested,
        input.last_drift_check_seconds,
        input.now_seconds,
        input.runtime_drift_recheck_seconds,
    )?;
    if !drift_recheck_due {
        emit_runtime_background_cert_artifacts(RuntimeBackgroundCertArtifactInput {
            certified_requested: input.certified_requested,
            cert_paths: input.cert_paths,
            now_seconds: input.now_seconds,
            scheduler_mode,
            scheduler_thresholds: input.scheduler_thresholds,
            scheduler_signals: input.scheduler_signals,
            signal_state: SchedulerSignalState {
                cpu_signals_unavailable,
                scheduler_signal_blind,
            },
            control_loop_output,
            control_loop_trace_event: control_loop_trace_event.clone(),
            cert_evaluation: None,
        })?;
        return Ok(RuntimeDriftTickDecision {
            scheduler_mode,
            maintenance_role,
            scrub_ioprio_decision,
            background_io_budget_deferred,
            background_io_token_bucket_state,
            drift_recheck_due: false,
            next_last_drift_check_seconds: input.last_drift_check_seconds,
            cert_evaluation: None,
            redundancy_status_epoch,
            transport_epoch_action,
            prune_decision,
            control_loop_output,
            control_loop_trace_event,
        });
    }

    let mut cert_reasons = validate_cert_environment_paths_with_profile_and_probes(
        false,
        input.cert_paths,
        cert_profile,
        input.observed_probe_ids,
    )?;
    append_runtime_cert_artifact_reasons(
        input.certified_requested,
        input.cert_paths,
        cert_profile,
        None,
        input.observed_probe_ids,
        &mut cert_reasons,
    )?;
    for reason in tuning_reasons {
        if !cert_reasons.iter().any(|existing| existing == &reason) {
            cert_reasons.push(reason);
        }
    }
    append_shared_vcpu_interference_reason(
        SharedVcpuInterferenceInput {
            certified_requested: input.certified_requested,
            shared_vcpu_profile: input.cert_shared_vcpu_profile,
            scheduler_signal_blind,
            last_drift_check_seconds: input.last_drift_check_seconds,
            now_seconds: input.now_seconds,
            scheduler_thresholds: input.scheduler_thresholds,
            scheduler_signals: input.scheduler_signals,
        },
        &mut cert_reasons,
    );
    if let Err(err) = validate_certified_environment_reasons(
        input.certified_requested,
        input.cert_shared_vcpu_profile,
        cpu_signals_unavailable,
        &cert_reasons,
    ) {
        let cert_evaluation = evaluate_cert_state(CertEvaluationInput {
            all_gates_passed: input.cert_all_gates_passed,
            reasons: cert_reasons.clone(),
            dcq_enabled_partitions: input.cert_dcq_enabled_partitions,
            os_is_windows: input.cert_os_is_windows,
            is_wsl2: input.cert_is_wsl2,
            durable_ack_attestation_valid: input.cert_durable_ack_attestation_valid,
            dual_dc_archival_ready: input.cert_dual_dc_archival_ready,
            replay_index_ready: input.cert_replay_index_ready,
            windows_crash_coverage_ready: input.cert_windows_crash_coverage_ready,
            shared_vcpu_profile: input.cert_shared_vcpu_profile,
            cpu_signals_unavailable,
            claim_scope_override: input.cert_claim_scope_override.clone(),
        })?;
        record_runtime_cert_gate_failure(
            input.certified_requested,
            input.cert_paths,
            &[],
            "edge-unknown",
            "drift",
            &cert_evaluation,
        )?;
        return Err(err);
    }
    let cert_evaluation = evaluate_cert_state(CertEvaluationInput {
        all_gates_passed: input.cert_all_gates_passed,
        reasons: cert_reasons,
        dcq_enabled_partitions: input.cert_dcq_enabled_partitions,
        os_is_windows: input.cert_os_is_windows,
        is_wsl2: input.cert_is_wsl2,
        durable_ack_attestation_valid: input.cert_durable_ack_attestation_valid,
        dual_dc_archival_ready: input.cert_dual_dc_archival_ready,
        replay_index_ready: input.cert_replay_index_ready,
        windows_crash_coverage_ready: input.cert_windows_crash_coverage_ready,
        shared_vcpu_profile: input.cert_shared_vcpu_profile,
        cpu_signals_unavailable,
        claim_scope_override: input.cert_claim_scope_override.clone(),
    })?;
    emit_runtime_background_cert_artifacts(RuntimeBackgroundCertArtifactInput {
        certified_requested: input.certified_requested,
        cert_paths: input.cert_paths,
        now_seconds: input.now_seconds,
        scheduler_mode,
        scheduler_thresholds: input.scheduler_thresholds,
        scheduler_signals: input.scheduler_signals,
        signal_state: SchedulerSignalState {
            cpu_signals_unavailable,
            scheduler_signal_blind,
        },
        control_loop_output,
        control_loop_trace_event: control_loop_trace_event.clone(),
        cert_evaluation: Some(&cert_evaluation),
    })?;
    Ok(RuntimeDriftTickDecision {
        scheduler_mode,
        maintenance_role,
        scrub_ioprio_decision,
        background_io_budget_deferred,
        background_io_token_bucket_state,
        drift_recheck_due: true,
        next_last_drift_check_seconds: input.now_seconds,
        cert_evaluation: Some(cert_evaluation),
        redundancy_status_epoch,
        transport_epoch_action,
        prune_decision,
        control_loop_output,
        control_loop_trace_event,
    })
}
