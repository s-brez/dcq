use super::super::*;
use super::prelude::*;

pub(super) fn read_tuning_plan_digest_field(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| DcqError::InvalidBinary("tuning_plan_digest artifact json"))?;
    value
        .get("tuning_plan_digest")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or(DcqError::InvalidFormat(
            "tuning_plan_digest",
            "missing tuning_plan_digest string",
        ))
}

pub(super) fn read_tuning_lock_digest_field(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| DcqError::InvalidBinary("dcq_tuning_lock artifact json"))?;
    value
        .get("tuning_plan_digest")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or(DcqError::InvalidFormat(
            "dcq_tuning_lock.tuning_plan_digest",
            "missing tuning_plan_digest string",
        ))
}

#[derive(Debug, Clone)]
pub(super) struct RuntimeBackgroundCertArtifactInput<'a> {
    pub(super) certified_requested: bool,
    pub(super) cert_paths: &'a [&'a Path],
    pub(super) now_seconds: u64,
    pub(super) scheduler_mode: SchedulerMode,
    pub(super) scheduler_thresholds: SchedulerThresholds,
    pub(super) scheduler_signals: SchedulerSignals,
    pub(super) signal_state: SchedulerSignalState,
    pub(super) control_loop_output: RuntimeControlLoopOutput,
    pub(super) control_loop_trace_event: SchedulerDecisionTrace,
    pub(super) cert_evaluation: Option<&'a CertEvaluation>,
}

#[derive(Debug, Clone)]
pub(super) struct RuntimeCeilingGapRequiredFields {
    commit_latency_p50_us: f64,
    commit_latency_p99_us: f64,
    commit_latency_p99_9_us: f64,
    commit_latency_p99_99_us: f64,
    dcq_cpu_steal_ratio: Option<f64>,
    dcq_cpu_throttle_ratio: Option<f64>,
    l_cc_p99_ns: Option<f64>,
    ratio_commit_rc99: f64,
    flush_floor_p99_us: f64,
    writeback_lag_bytes_at_barrier_issue_p99: f64,
    append_minor_faults_delta: f64,
    p99_commit_latency_us_max: Option<f64>,
    l_cc_p99_ns_baseline: Option<f64>,
    append_minor_faults_per_sec_max: Option<f64>,
    barrier_backend: Option<String>,
    cert_state: String,
    dcq_cert_claims_allowed: bool,
}

pub(super) fn emit_runtime_background_cert_artifacts(
    input: RuntimeBackgroundCertArtifactInput<'_>,
) -> Result<()> {
    if !input.certified_requested {
        return Ok(());
    }
    validate_required_metric_family_catalog()?;
    let Some(run_dir) = input.cert_paths.first().copied() else {
        return Err(DcqError::FailClosed(
            "certified runs require cert_paths for runtime artifact emission",
        ));
    };
    let (offered_rate_bytes_per_sec, achieved_rate_bytes_per_sec) =
        resolve_runtime_ceiling_gap_rates(run_dir, input.scheduler_mode, input.control_loop_output);
    let required_fields = resolve_runtime_ceiling_gap_required_fields(
        run_dir,
        input.scheduler_signals,
        input.cert_evaluation,
    );
    let reason_codes = resolve_runtime_cert_reason_codes(run_dir, input.cert_evaluation);
    let ceiling_gap_class = resolve_runtime_ceiling_gap_class(
        &required_fields,
        input.scheduler_thresholds,
        input.scheduler_signals,
        &reason_codes,
    );
    append_ceiling_gap_bundle_v2_jsonl(
        &run_dir.join("ceiling_gap_bundle_v2.jsonl"),
        &CeilingGapSampleV2 {
            ts_ns: input.now_seconds.saturating_mul(1_000_000_000),
            partition_hash: "runtime".to_string(),
            commit_latency_p50_us: required_fields.commit_latency_p50_us,
            commit_latency_p99_us: required_fields.commit_latency_p99_us,
            commit_latency_p99_9_us: required_fields.commit_latency_p99_9_us,
            commit_latency_p99_99_us: required_fields.commit_latency_p99_99_us,
            dcq_cpu_steal_ratio: required_fields.dcq_cpu_steal_ratio,
            dcq_cpu_throttle_ratio: required_fields.dcq_cpu_throttle_ratio,
            l_cc_p99_ns: required_fields.l_cc_p99_ns,
            ratio_commit_rc99: required_fields.ratio_commit_rc99,
            flush_floor_p99_us: required_fields.flush_floor_p99_us,
            writeback_lag_bytes_at_barrier_issue_p99: required_fields
                .writeback_lag_bytes_at_barrier_issue_p99,
            append_minor_faults_delta: required_fields.append_minor_faults_delta,
            cert_state: required_fields.cert_state,
            dcq_cpu_signals_unavailable: input.signal_state.cpu_signals_unavailable,
            dcq_cert_claims_allowed: required_fields.dcq_cert_claims_allowed,
            ceiling_gap_class: ceiling_gap_class.to_owned(),
            offered_rate_bytes_per_sec,
            achieved_rate_bytes_per_sec,
            gap_bytes_per_sec: offered_rate_bytes_per_sec
                .saturating_sub(achieved_rate_bytes_per_sec),
            cpu_signals_unavailable: input.signal_state.cpu_signals_unavailable,
            scheduler_signal_blind: input.signal_state.scheduler_signal_blind,
        },
    )?;
    append_vm_writeback_ts_jsonl(
        &run_dir.join("vm_writeback_ts.jsonl"),
        &VmWritebackSample {
            ts_ns: input.now_seconds.saturating_mul(1_000_000_000),
            dirty_bytes: input.scheduler_signals.dirty_headroom_bytes,
            writeback_bytes: 0,
            throttle_ratio_bps: input.scheduler_signals.cpu_throttle_ratio.map(|value| {
                let scaled = (value * 10_000.0).round();
                scaled.clamp(0.0, u32::MAX as f64) as u32
            }),
            cpu_signals_unavailable: input.signal_state.cpu_signals_unavailable,
            scheduler_signal_blind: input.signal_state.scheduler_signal_blind,
        },
    )?;
    emit_runtime_control_loop_trace_to_tuning_report(
        &run_dir.join("tuning_report.json"),
        input.control_loop_trace_event,
        input.control_loop_output,
    )?;
    Ok(())
}

pub(super) fn resolve_runtime_ceiling_gap_required_fields(
    run_dir: &Path,
    scheduler_signals: SchedulerSignals,
    cert_evaluation: Option<&CertEvaluation>,
) -> RuntimeCeilingGapRequiredFields {
    let (
        commit_latency_p50_us,
        commit_latency_p99_us,
        commit_latency_p99_9_us,
        commit_latency_p99_99_us,
    ) = resolve_runtime_commit_latency_quantiles(scheduler_signals);
    let dcq_cpu_steal_ratio = scheduler_signals
        .steal_ratio
        .filter(|value| value.is_finite() && *value >= 0.0);
    let dcq_cpu_throttle_ratio = scheduler_signals
        .cpu_throttle_ratio
        .filter(|value| value.is_finite() && *value >= 0.0);
    let l_cc_p99_ns = read_runtime_tuning_report_numeric_field(run_dir, "l_cc_p99_ns")
        .filter(|value| value.is_finite() && *value >= 0.0);
    let ratio_commit_rc99 = resolve_runtime_ratio_commit_rc99(run_dir);
    let flush_floor_p99_us =
        resolve_runtime_non_negative_f64(run_dir, "flush_floor_p99_us").unwrap_or(0.0);
    let writeback_lag_bytes_at_barrier_issue_p99 =
        resolve_runtime_non_negative_f64(run_dir, "writeback_lag_bytes_at_barrier_issue_p99")
            .unwrap_or(0.0);
    let append_minor_faults_delta =
        resolve_runtime_non_negative_f64(run_dir, "append_minor_faults_delta").unwrap_or(0.0);
    let p99_commit_latency_us_max =
        resolve_runtime_non_negative_f64(run_dir, "p99_commit_latency_us_max");
    let l_cc_p99_ns_baseline = resolve_runtime_first_non_negative_f64(
        run_dir,
        &[
            "l_cc_p99_ns_baseline",
            "l_cc_p99_ns_tuning_baseline",
            "l_cc_p99_ns_reference",
        ],
    );
    let append_minor_faults_per_sec_max =
        resolve_runtime_non_negative_f64(run_dir, "append_minor_faults_per_sec_max");
    let barrier_backend = resolve_runtime_tuning_report_string_field(run_dir, "barrier_backend")
        .or_else(|| resolve_runtime_tuning_lock_string_field(run_dir, "barrier_backend"));
    let cert_state = resolve_runtime_cert_state_label(run_dir, cert_evaluation);
    let dcq_cert_claims_allowed = cert_evaluation
        .map(|evaluation| evaluation.dcq_cert_claims_allowed)
        .or_else(|| {
            read_json_bool_field(
                &run_dir.join("cert_claims_allowed.json"),
                "dcq_cert_claims_allowed",
            )
        })
        .unwrap_or(false);

    RuntimeCeilingGapRequiredFields {
        commit_latency_p50_us,
        commit_latency_p99_us,
        commit_latency_p99_9_us,
        commit_latency_p99_99_us,
        dcq_cpu_steal_ratio,
        dcq_cpu_throttle_ratio,
        l_cc_p99_ns,
        ratio_commit_rc99,
        flush_floor_p99_us,
        writeback_lag_bytes_at_barrier_issue_p99,
        append_minor_faults_delta,
        p99_commit_latency_us_max,
        l_cc_p99_ns_baseline,
        append_minor_faults_per_sec_max,
        barrier_backend,
        cert_state,
        dcq_cert_claims_allowed,
    }
}

pub(super) fn resolve_runtime_cert_reason_codes(
    run_dir: &Path,
    cert_evaluation: Option<&CertEvaluation>,
) -> Vec<String> {
    if let Some(evaluation) = cert_evaluation {
        return evaluation.reasons.clone();
    }
    read_json_value(&run_dir.join("cert_state.json"))
        .and_then(|value| {
            value.get("reasons").and_then(Value::as_array).map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
        })
        .unwrap_or_default()
}

pub(super) fn resolve_runtime_ceiling_gap_class(
    fields: &RuntimeCeilingGapRequiredFields,
    scheduler_thresholds: SchedulerThresholds,
    scheduler_signals: SchedulerSignals,
    reason_codes: &[String],
) -> &'static str {
    if fields.ratio_commit_rc99 <= 1.25
        && fields.p99_commit_latency_us_max.is_some_and(|p99_gate| {
            p99_gate > 0.0 && (fields.commit_latency_p99_us - p99_gate).abs() <= (p99_gate * 0.10)
        })
    {
        return "disk_bound";
    }

    if fields
        .l_cc_p99_ns
        .zip(fields.l_cc_p99_ns_baseline)
        .is_some_and(|(observed, baseline)| baseline > 0.0 && observed >= baseline * 1.10)
    {
        return "cacheline_bound";
    }

    let p99_elevated = fields
        .p99_commit_latency_us_max
        .is_some_and(|gate| gate > 0.0 && fields.commit_latency_p99_us > gate)
        || (fields.p99_commit_latency_us_max.is_none() && fields.commit_latency_p99_us > 0.0);
    let throttle_exceeded = fields
        .dcq_cpu_throttle_ratio
        .is_some_and(|value| value >= scheduler_thresholds.cpu_throttle_ratio_full_threshold);
    let steal_exceeded = fields
        .dcq_cpu_steal_ratio
        .is_some_and(|value| value >= scheduler_thresholds.steal_ratio_threshold);
    if (throttle_exceeded || steal_exceeded) && p99_elevated {
        return "scheduler_bound";
    }

    let shared_vcpu_pagefault = fields
        .append_minor_faults_per_sec_max
        .is_some_and(|budget| budget > 0.0 && fields.append_minor_faults_delta > budget);
    let bare_metal_pagefault = fields
        .append_minor_faults_per_sec_max
        .is_none_or(|budget| budget <= 0.0)
        && fields.append_minor_faults_delta > 0.0;
    if shared_vcpu_pagefault || bare_metal_pagefault {
        return "pagefault_bound";
    }

    let io_uring_backend = fields.barrier_backend.as_deref() == Some("io_uring");
    let io_uring_misconfig = io_uring_backend
        && reason_codes
            .iter()
            .any(|reason| reason.starts_with("NOT_CERTIFIED_IORING_"));
    if io_uring_misconfig {
        return "io_uring_misconfig";
    }

    let _ = scheduler_signals;
    "unknown"
}

pub(super) fn resolve_runtime_commit_latency_quantiles(
    scheduler_signals: SchedulerSignals,
) -> (f64, f64, f64, f64) {
    let p99 = scheduler_signals.barrier_duration_p99_us.unwrap_or(0) as f64;
    let p50 = scheduler_signals
        .barrier_duration_p95_us
        .unwrap_or(scheduler_signals.barrier_duration_p99_us.unwrap_or(0)) as f64;
    (p50, p99, p99, p99)
}

pub(super) fn resolve_runtime_ratio_commit_rc99(run_dir: &Path) -> f64 {
    read_runtime_tuning_report_numeric_field(run_dir, "ratio_commit_rc99")
        .or_else(|| read_runtime_tuning_lock_numeric_field(run_dir, "ratio_commit_rc99"))
        .filter(|value| value.is_finite() && *value >= 0.0)
        .unwrap_or(1.0)
}

pub(super) fn resolve_runtime_control_loop_flush_floor_p99_us(
    shared_vcpu_profile: bool,
    cert_paths: &[&Path],
) -> Option<u64> {
    if !shared_vcpu_profile {
        return None;
    }
    let run_dir = cert_paths.first().copied()?;
    resolve_runtime_non_negative_f64(run_dir, "flush_floor_p99_us")
        .map(|value| value.ceil().clamp(0.0, u64::MAX as f64) as u64)
}

pub(super) fn resolve_runtime_non_negative_f64(run_dir: &Path, key: &str) -> Option<f64> {
    read_runtime_tuning_report_numeric_field(run_dir, key)
        .or_else(|| read_runtime_tuning_lock_numeric_field(run_dir, key))
        .filter(|value| value.is_finite() && *value >= 0.0)
}

pub(super) fn resolve_runtime_first_non_negative_f64(run_dir: &Path, keys: &[&str]) -> Option<f64> {
    keys.iter()
        .find_map(|key| resolve_runtime_non_negative_f64(run_dir, key))
}

pub(crate) fn resolve_runtime_cert_state_label(
    run_dir: &Path,
    cert_evaluation: Option<&CertEvaluation>,
) -> String {
    cert_evaluation
        .map(|evaluation| cert_state_label(evaluation.cert_state).to_string())
        .or_else(|| {
            let value = read_json_value(&run_dir.join("cert_state.json"))?;
            let cert_state = value.get("cert_state").and_then(Value::as_str)?;
            parse_cert_state_label(cert_state).map(ToString::to_string)
        })
        .unwrap_or_else(|| cert_state_label(CertState::NonCertified).to_string())
}

pub(super) fn cert_state_label(value: CertState) -> &'static str {
    match value {
        CertState::Certified => "certified",
        CertState::Degraded => "degraded",
        CertState::NonCertified => "non_certified",
    }
}

pub(super) fn read_runtime_tuning_report_numeric_field(run_dir: &Path, key: &str) -> Option<f64> {
    read_json_numeric_field(&run_dir.join("tuning_report.json"), key)
}

pub(super) fn read_runtime_tuning_lock_numeric_field(run_dir: &Path, key: &str) -> Option<f64> {
    let value = read_json_value(&run_dir.join("dcq_tuning_lock.json"))?;
    value
        .get("locked_values")
        .and_then(Value::as_object)
        .and_then(|map| map.get(key))
        .and_then(Value::as_f64)
}

pub(super) fn resolve_runtime_tuning_report_string_field(
    run_dir: &Path,
    key: &str,
) -> Option<String> {
    read_json_string_field(&run_dir.join("tuning_report.json"), key)
}

pub(super) fn resolve_runtime_tuning_lock_string_field(
    run_dir: &Path,
    key: &str,
) -> Option<String> {
    let value = read_json_value(&run_dir.join("dcq_tuning_lock.json"))?;
    value
        .get("locked_values")
        .and_then(Value::as_object)
        .and_then(|map| map.get(key))
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

pub(super) fn read_json_value(path: &Path) -> Option<Value> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub(super) fn read_required_json_value(path: &Path, artifact_id: &'static str) -> Result<Value> {
    let bytes = std::fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|_| DcqError::InvalidBinary(artifact_id))
}

pub(super) fn read_json_numeric_field(path: &Path, key: &str) -> Option<f64> {
    read_json_value(path)?.get(key).and_then(Value::as_f64)
}

pub(super) fn read_json_bool_field(path: &Path, key: &str) -> Option<bool> {
    read_json_value(path)?.get(key).and_then(Value::as_bool)
}

pub(super) fn read_json_string_field(path: &Path, key: &str) -> Option<String> {
    read_json_value(path)?
        .get(key)
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

pub(super) fn resolve_runtime_ceiling_gap_rates(
    run_dir: &Path,
    scheduler_mode: SchedulerMode,
    control_loop_output: RuntimeControlLoopOutput,
) -> (u64, u64) {
    let offered_path = run_dir.join("offered_rate_ts.json");
    let achieved_path = run_dir.join("achieved_rate_ts.json");
    if let (Some(offered), Some(achieved)) = (
        latest_rate_per_second(&offered_path),
        latest_rate_per_second(&achieved_path),
    ) {
        return (offered, achieved.min(offered));
    }

    let offered = control_loop_output.max_uncommitted_bytes_resolved.max(1);
    let achieved =
        if scheduler_mode == SchedulerMode::Degraded || scheduler_mode == SchedulerMode::Recovery {
            offered.saturating_mul(95) / 100
        } else {
            offered
        };
    (offered, achieved)
}

pub(super) fn latest_rate_per_second(path: &Path) -> Option<u64> {
    let bytes = fs::read(path).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let series = value.as_array()?;
    let sample = series.last()?;
    sample
        .get("rate_per_sec")
        .and_then(Value::as_f64)
        .map(|value| value.max(0.0).round() as u64)
}

pub(super) fn reason_is_cpu_signals_unavailable(reason: &NotCertifiedReasonCode) -> bool {
    matches!(
        reason,
        NotCertifiedReasonCode::Env { detail } if detail == "CPU_SIGNALS_UNAVAILABLE"
    )
}

pub(super) fn reason_is_interference(reason: &NotCertifiedReasonCode) -> bool {
    matches!(reason, NotCertifiedReasonCode::Interference)
}

pub(super) fn interference_threshold_exceeded(
    scheduler_thresholds: SchedulerThresholds,
    scheduler_signals: SchedulerSignals,
) -> bool {
    scheduler_signals
        .io_pressure_full_avg10
        .is_some_and(|value| value >= scheduler_thresholds.io_pressure_full_avg10_threshold)
        || scheduler_signals
            .cpu_pressure_full_avg10
            .is_some_and(|value| value >= scheduler_thresholds.cpu_pressure_full_avg10_threshold)
        || scheduler_signals
            .steal_ratio
            .is_some_and(|value| value >= scheduler_thresholds.steal_ratio_threshold)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SharedVcpuInterferenceInput {
    pub(super) certified_requested: bool,
    pub(super) shared_vcpu_profile: bool,
    pub(super) scheduler_signal_blind: bool,
    pub(super) last_drift_check_seconds: u64,
    pub(super) now_seconds: u64,
    pub(super) scheduler_thresholds: SchedulerThresholds,
    pub(super) scheduler_signals: SchedulerSignals,
}

pub(crate) fn append_shared_vcpu_interference_reason(
    input: SharedVcpuInterferenceInput,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    if !input.certified_requested || !input.shared_vcpu_profile || input.scheduler_signal_blind {
        return;
    }
    let sustained_window_seconds = input
        .now_seconds
        .saturating_sub(input.last_drift_check_seconds);
    if sustained_window_seconds < 30 {
        return;
    }
    if !interference_threshold_exceeded(input.scheduler_thresholds, input.scheduler_signals) {
        return;
    }
    if !reasons
        .iter()
        .any(|reason| reason == &NotCertifiedReasonCode::Interference)
    {
        reasons.push(NotCertifiedReasonCode::Interference);
    }
}

/// Validate certified environment reasons before cert-state evaluation.
///
/// Regardless of certification mode, paths under `/mnt/<drive>` are always
/// storage-ineligible for DCQ and must fail closed.
///
/// Certified runs are fail-closed unless the reason set is limited to
/// non-fatal shared-vCPU drift classes (`CPU_SIGNALS_UNAVAILABLE` and/or
/// `NOT_CERTIFIED_INTERFERENCE`).
pub fn validate_certified_environment_reasons(
    certified_requested: bool,
    shared_vcpu_profile: bool,
    cpu_signals_unavailable: bool,
    reasons: &[NotCertifiedReasonCode],
) -> Result<()> {
    let storage_path_ineligible = reasons.iter().any(|reason| {
        matches!(
            reason,
            NotCertifiedReasonCode::Env { detail } if detail == "MNT_PATH"
        )
    });
    if storage_path_ineligible {
        return Err(DcqError::FailClosed(
            "storage path under /mnt is ineligible for DCQ runtime",
        ));
    }

    if !certified_requested || reasons.is_empty() {
        return Ok(());
    }
    let degraded_allowed = shared_vcpu_profile
        && cpu_signals_unavailable
        && reasons.iter().all(reason_is_cpu_signals_unavailable);
    let interference_only_allowed =
        shared_vcpu_profile && reasons.iter().all(reason_is_interference);
    let has_cpu_signal_reason = reasons.iter().any(reason_is_cpu_signals_unavailable);
    let mixed_non_fatal_allowed = shared_vcpu_profile
        && reasons.iter().all(|reason| {
            reason_is_cpu_signals_unavailable(reason) || reason_is_interference(reason)
        })
        && (!has_cpu_signal_reason || cpu_signals_unavailable);
    if degraded_allowed || interference_only_allowed || mixed_non_fatal_allowed {
        return Ok(());
    }
    Err(DcqError::FailClosed(
        "certified environment validation failed",
    ))
}

pub(super) fn scheduler_signal_blind(shared_vcpu_profile: bool, signals: SchedulerSignals) -> bool {
    if !shared_vcpu_profile {
        return false;
    }
    evaluate_scheduler_signal_blind(signals)
}
