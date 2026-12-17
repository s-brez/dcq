use super::*;

/// Execute startup runtime gates in production lifecycle order.
pub fn run_runtime_startup(input: RuntimeStartupInput<'_>) -> Result<RuntimeStartupDecision> {
    let (decision, _partition_writer_locks) =
        run_runtime_startup_with_partition_writer_locks(input, None, |_| Ok(()))?;
    Ok(decision)
}

pub(crate) fn run_runtime_startup_with_partition_writer_locks(
    input: RuntimeStartupInput<'_>,
    measured: Option<crate::storage::BarrierTiming>,
    check: impl FnOnce(&[PartitionWriterLock]) -> Result<()>,
) -> Result<(RuntimeStartupDecision, Vec<PartitionWriterLock>)> {
    validate_runtime_drift_recheck_seconds(input.startup_validation.runtime_drift_recheck_seconds)?;
    validate_runtime_startup_blocking_isolation(
        input.startup_validation,
        input.certified_requested,
        input.cert_all_gates_passed,
        input.cert_paths,
        input.cert_os_is_windows,
        input.cert_shared_vcpu_profile,
        input.cert_profile,
    )?;
    validate_runtime_bare_metal_cpu_isolation_enforcement(
        input.certified_requested,
        input.cert_os_is_windows,
        input.cert_profile,
        input
            .startup_validation
            .bare_metal_cpu_isolation_enforcement,
    )?;
    validate_runtime_startup_scan_pipeline_policy(
        input.startup_recovery.scan_config,
        input.certified_requested,
        input.cert_shared_vcpu_profile,
        input.cert_os_is_windows,
    )?;
    validate_runtime_startup_replay_index_checkpoint_policy(
        input.startup_recovery.scan_config,
        input.certified_requested,
    )?;
    validate_runtime_cert_profile_selection(
        input.certified_requested,
        input.cert_profile,
        input.cert_profile_id,
        input.cert_profiles_dir,
    )?;
    let partition_writer_locks = acquire_runtime_partition_writer_locks(
        input.startup_validation,
        input.startup_recovery,
        input.cert_paths,
    )?;
    check(&partition_writer_locks)?;
    let cert_profile = require_certified_profile(input.certified_requested, input.cert_profile)?;
    let background_io_policy = resolve_background_io_policy(cert_profile)?;
    let control_plane = input.control_plane.clone();
    let local_node_id = control_plane.local_node_id;
    let startup_recovery_audit = run_runtime_startup_recovery(
        input.startup_recovery,
        input.certified_requested,
        input.cert_paths,
        input.startup_validation.partition_keys,
        cert_profile,
    )?;
    validate_runtime_startup_validation_gates(
        control_plane.clone(),
        input.startup_validation,
        cert_profile,
        input.certified_requested,
    )?;
    let transport_dispatch_binding =
        match validate_startup_control_plane_binding(input.control_plane) {
            Ok(binding) => binding,
            Err(err) => {
                append_startup_transport_incidents(
                    input.cert_paths,
                    input.startup_validation.partition_keys,
                    local_node_id,
                    &err,
                )?;
                return Err(err);
            }
        };
    if let Err(err) = validate_runtime_transport_startup_gates(
        control_plane,
        &input.transport,
        transport_dispatch_binding.transport_profile_id(),
    ) {
        append_startup_transport_incidents(
            input.cert_paths,
            input.startup_validation.partition_keys,
            local_node_id,
            &err,
        )?;
        return Err(err);
    }
    let cpu_signals_unavailable =
        cpu_signals_unavailable(input.cert_shared_vcpu_profile, input.scheduler_signals);
    let scheduler_signal_blind =
        scheduler_signal_blind(input.cert_shared_vcpu_profile, input.scheduler_signals);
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
        Some(input.transport.transport_capability_manifest),
        input.observed_probe_ids,
        &mut cert_reasons,
    )?;
    append_runtime_tuning_lock_reasons(
        input.certified_requested,
        input.cert_paths,
        input.observed_probe_ids,
        &mut cert_reasons,
    )?;
    append_runtime_minor_fault_budget_reasons(
        input.certified_requested,
        input.cert_paths,
        cert_profile,
        &mut cert_reasons,
    )?;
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
            input.startup_validation.partition_keys,
            local_node_id,
            "startup",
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
    let scheduler_mode = evaluate_scheduler_mode(
        input.certified_requested && input.cert_shared_vcpu_profile,
        input.scheduler_thresholds,
        input.scheduler_signals,
    )?;
    let flush_floor_p99_us = resolve_runtime_control_loop_flush_floor_p99_us(
        input.cert_shared_vcpu_profile,
        input.cert_paths,
    );
    let mut control_loop_mode_state = RuntimeControlLoopModeState::default();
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
        &mut control_loop_mode_state,
    )?;
    let mut maintenance_role = select_scheduler_maintenance_role(SchedulerMaintenanceInput {
        cpu_signals_unavailable,
        scheduler_signal_blind,
        psi_threshold_exceeded: input.cert_shared_vcpu_profile
            && scheduler_psi_threshold_exceeded(
                input.scheduler_thresholds,
                input.scheduler_signals,
            ),
        requests: input.maintenance_requests,
    });
    let (gated_role, background_io_budget_deferred, background_io_token_bucket_state) =
        gate_background_maintenance_role(
            maintenance_role,
            background_io_policy.as_ref(),
            input.scheduler_thresholds,
            input.scheduler_signals,
            0,
            BackgroundIoTokenBucketState::default(),
        )?;
    maintenance_role = gated_role;
    let scrub_ioprio_decision = evaluate_runtime_scrub_ioprio_gate()?;
    let cgroup_outcome = if let Some(policy) = background_io_policy.as_ref() {
        apply_background_io_cgroup_policy_outcome(
            &policy.cgroup_policy,
            input.certified_requested,
            BackgroundIoCgroupLane::BackgroundAgent,
            runtime_current_thread_id(),
        )?
    } else {
        BackgroundIoCgroupApplyOutcome {
            applied: false,
            unavailable: false,
        }
    };
    let non_background_cgroup_outcome = if let Some(policy) = background_io_policy.as_ref() {
        audit_startup_non_background_cgroup_residency(
            &policy.cgroup_policy,
            input.certified_requested,
            input.startup_validation,
        )?
    } else {
        BackgroundIoCgroupApplyOutcome {
            applied: false,
            unavailable: false,
        }
    };
    let background_io_cgroup_unavailable =
        cgroup_outcome.unavailable || non_background_cgroup_outcome.unavailable;
    let background_io_cgroup_applied = cgroup_outcome.applied && !background_io_cgroup_unavailable;
    let control_loop_trace_event = build_scheduler_decision_trace_event(
        0,
        scheduler_mode,
        "startup",
        maintenance_role,
        input.scheduler_signals,
        SchedulerSignalState {
            cpu_signals_unavailable,
            scheduler_signal_blind,
        },
        control_loop_output,
    );
    Ok((
        RuntimeStartupDecision {
            transport_dispatch_binding,
            scheduler_mode,
            maintenance_role,
            scrub_ioprio_decision,
            background_io_cgroup_applied,
            background_io_cgroup_unavailable,
            background_io_budget_deferred,
            background_io_token_bucket_state,
            cert_evaluation,
            control_loop_output,
            control_loop_trace_event,
            startup_recovery_audit,
        },
        partition_writer_locks,
    ))
}
