use super::*;

fn ratio_to_bps_u64(value: Option<f64>) -> Option<u64> {
    value.map(|raw| {
        if !raw.is_finite() {
            return 0;
        }
        let scaled = (raw * 10_000.0).round();
        scaled.clamp(0.0, u64::MAX as f64) as u64
    })
}

pub(in crate::runtime::gates) fn build_scheduler_decision_trace_event(
    ts_ns: u64,
    mode: SchedulerMode,
    reason: &'static str,
    selected_maintenance_role: Option<SchedulerMaintenanceRole>,
    scheduler_signals: SchedulerSignals,
    signal_state: SchedulerSignalState,
    control_loop_output: RuntimeControlLoopOutput,
) -> SchedulerDecisionTrace {
    SchedulerDecisionTrace {
        ts_ns,
        mode,
        reason,
        previous_mode: None,
        mode_transition: false,
        selected_maintenance_role,
        input_cpu_pressure_some_avg10_bps: ratio_to_bps_u64(
            scheduler_signals.cpu_pressure_some_avg10,
        ),
        input_cpu_pressure_full_avg10_bps: ratio_to_bps_u64(
            scheduler_signals.cpu_pressure_full_avg10,
        ),
        input_io_pressure_some_avg10_bps: ratio_to_bps_u64(
            scheduler_signals.io_pressure_some_avg10,
        ),
        input_io_pressure_full_avg10_bps: ratio_to_bps_u64(
            scheduler_signals.io_pressure_full_avg10,
        ),
        input_cpu_throttle_ratio_bps: ratio_to_bps_u64(scheduler_signals.cpu_throttle_ratio),
        input_steal_ratio_bps: ratio_to_bps_u64(scheduler_signals.steal_ratio),
        input_cpu_signals_unavailable: signal_state.cpu_signals_unavailable,
        input_scheduler_signal_blind: signal_state.scheduler_signal_blind,
        input_dirty_headroom_bytes: scheduler_signals.dirty_headroom_bytes,
        output_commit_max_delay_us_resolved: control_loop_output.commit_max_delay_us_resolved,
        output_commit_max_records_resolved: control_loop_output.commit_max_records_resolved,
        output_max_uncommitted_bytes_resolved: control_loop_output.max_uncommitted_bytes_resolved,
        output_durability_max_delay_us_resolved: control_loop_output
            .durability_max_delay_us_resolved,
        output_writeback_max_bytes_per_sec_effective: control_loop_output
            .writeback_max_bytes_per_sec_effective,
        output_oscillation_mode: control_loop_output.oscillation_mode,
        output_pause_admissions: control_loop_output.pause_admissions,
    }
}

fn scheduler_mode_label(mode: SchedulerMode) -> &'static str {
    match mode {
        SchedulerMode::Normal => "normal",
        SchedulerMode::Degraded => "degraded",
        SchedulerMode::Recovery => "recovery",
    }
}

fn scheduler_maintenance_role_label(role: SchedulerMaintenanceRole) -> &'static str {
    match role {
        SchedulerMaintenanceRole::DiskBudgetEmergency => "disk_budget_emergency",
        SchedulerMaintenanceRole::ScrubberDeadline => "scrubber_deadline",
        SchedulerMaintenanceRole::PruningHeadroom => "pruning_headroom",
        SchedulerMaintenanceRole::CacheEvictionBehindDownstreamAck => {
            "cache_eviction_behind_downstream_ack"
        }
        SchedulerMaintenanceRole::ManifestMaintenance => "manifest_maintenance",
    }
}

pub(crate) fn update_scheduler_transition_fields(
    trace_event: &mut SchedulerDecisionTrace,
    previous_mode: Option<SchedulerMode>,
) {
    trace_event.previous_mode = previous_mode;
    trace_event.mode_transition = previous_mode.is_some_and(|prior| prior != trace_event.mode);
}

fn scheduler_mode_from_label(value: &str) -> Option<SchedulerMode> {
    match value {
        "normal" => Some(SchedulerMode::Normal),
        "degraded" => Some(SchedulerMode::Degraded),
        "recovery" => Some(SchedulerMode::Recovery),
        _ => None,
    }
}

pub(crate) fn scheduler_decision_trace_to_json_value(entry: SchedulerDecisionTrace) -> Value {
    let mut value = Map::new();
    value.insert("ts_ns".to_string(), Value::from(entry.ts_ns));
    value.insert(
        "previous_mode".to_string(),
        entry
            .previous_mode
            .map(|mode| Value::from(scheduler_mode_label(mode)))
            .unwrap_or(Value::Null),
    );
    value.insert(
        "mode_transition".to_string(),
        Value::from(entry.mode_transition),
    );
    value.insert(
        "mode".to_string(),
        Value::from(scheduler_mode_label(entry.mode)),
    );
    value.insert("reason".to_string(), Value::from(entry.reason));
    value.insert(
        "selected_maintenance_role".to_string(),
        entry
            .selected_maintenance_role
            .map(|role| Value::from(scheduler_maintenance_role_label(role)))
            .unwrap_or(Value::Null),
    );
    value.insert(
        "input_cpu_pressure_some_avg10_bps".to_string(),
        entry
            .input_cpu_pressure_some_avg10_bps
            .map(Value::from)
            .unwrap_or(Value::Null),
    );
    value.insert(
        "input_cpu_pressure_full_avg10_bps".to_string(),
        entry
            .input_cpu_pressure_full_avg10_bps
            .map(Value::from)
            .unwrap_or(Value::Null),
    );
    value.insert(
        "input_io_pressure_some_avg10_bps".to_string(),
        entry
            .input_io_pressure_some_avg10_bps
            .map(Value::from)
            .unwrap_or(Value::Null),
    );
    value.insert(
        "input_io_pressure_full_avg10_bps".to_string(),
        entry
            .input_io_pressure_full_avg10_bps
            .map(Value::from)
            .unwrap_or(Value::Null),
    );
    value.insert(
        "input_cpu_throttle_ratio_bps".to_string(),
        entry
            .input_cpu_throttle_ratio_bps
            .map(Value::from)
            .unwrap_or(Value::Null),
    );
    value.insert(
        "input_steal_ratio_bps".to_string(),
        entry
            .input_steal_ratio_bps
            .map(Value::from)
            .unwrap_or(Value::Null),
    );
    value.insert(
        "input_cpu_signals_unavailable".to_string(),
        Value::from(entry.input_cpu_signals_unavailable),
    );
    value.insert(
        "input_scheduler_signal_blind".to_string(),
        Value::from(entry.input_scheduler_signal_blind),
    );
    value.insert(
        "input_dirty_headroom_bytes".to_string(),
        Value::from(entry.input_dirty_headroom_bytes),
    );
    value.insert(
        "output_commit_max_delay_us_resolved".to_string(),
        Value::from(entry.output_commit_max_delay_us_resolved),
    );
    value.insert(
        "output_commit_max_records_resolved".to_string(),
        Value::from(entry.output_commit_max_records_resolved),
    );
    value.insert(
        "output_max_uncommitted_bytes_resolved".to_string(),
        Value::from(entry.output_max_uncommitted_bytes_resolved),
    );
    value.insert(
        "output_durability_max_delay_us_resolved".to_string(),
        Value::from(entry.output_durability_max_delay_us_resolved),
    );
    value.insert(
        "output_writeback_max_bytes_per_sec_effective".to_string(),
        Value::from(entry.output_writeback_max_bytes_per_sec_effective),
    );
    value.insert(
        "output_oscillation_mode".to_string(),
        Value::from(entry.output_oscillation_mode),
    );
    value.insert(
        "output_pause_admissions".to_string(),
        Value::from(entry.output_pause_admissions),
    );
    Value::Object(value)
}

pub(crate) fn runtime_control_loop_output_to_json_value(output: RuntimeControlLoopOutput) -> Value {
    let mut value = Map::new();
    value.insert(
        "commit_max_delay_us_resolved".to_string(),
        Value::from(output.commit_max_delay_us_resolved),
    );
    value.insert(
        "commit_max_records_resolved".to_string(),
        Value::from(output.commit_max_records_resolved),
    );
    value.insert(
        "max_uncommitted_bytes_resolved".to_string(),
        Value::from(output.max_uncommitted_bytes_resolved),
    );
    value.insert(
        "durability_max_delay_us_resolved".to_string(),
        Value::from(output.durability_max_delay_us_resolved),
    );
    value.insert(
        "writeback_max_bytes_per_sec_effective".to_string(),
        Value::from(output.writeback_max_bytes_per_sec_effective),
    );
    value.insert(
        "oscillation_mode".to_string(),
        Value::from(output.oscillation_mode),
    );
    value.insert(
        "pause_admissions".to_string(),
        Value::from(output.pause_admissions),
    );
    Value::Object(value)
}

fn parse_runtime_tuning_report_json(path: &Path) -> Result<Map<String, Value>> {
    if !path.exists() {
        return Ok(Map::new());
    }
    let raw = fs::read(path)?;
    let parsed: Value = serde_json::from_slice(&raw)
        .map_err(|_| DcqError::FailClosed("runtime tuning_report artifact is invalid JSON"))?;
    parsed.as_object().cloned().ok_or(DcqError::FailClosed(
        "runtime tuning_report artifact must be a JSON object",
    ))
}

fn write_runtime_tuning_report_json(path: &Path, report: Map<String, Value>) -> Result<()> {
    let encoded = serde_json::to_vec(&Value::Object(report))
        .map_err(|_| DcqError::InvalidBinary("runtime tuning_report artifact encode"))?;
    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, encoded)?;
    match fs::rename(&tmp_path, path) {
        Ok(()) => Ok(()),
        Err(_) if path.exists() => {
            fs::remove_file(path)?;
            fs::rename(&tmp_path, path)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

pub(in crate::runtime::gates) fn emit_runtime_control_loop_trace_to_tuning_report(
    report_path: &Path,
    mut trace_event: SchedulerDecisionTrace,
    control_loop_output: RuntimeControlLoopOutput,
) -> Result<()> {
    let mut report = parse_runtime_tuning_report_json(report_path)?;
    let mut trace = report
        .remove("scheduler_control_loop_decision_trace_v1")
        .and_then(|value| value.as_array().cloned())
        .unwrap_or_default();
    if trace_event.previous_mode.is_none() {
        let previous_mode = trace
            .last()
            .and_then(Value::as_object)
            .and_then(|entry| entry.get("mode"))
            .and_then(Value::as_str)
            .and_then(scheduler_mode_from_label);
        update_scheduler_transition_fields(&mut trace_event, previous_mode);
    }
    trace.push(scheduler_decision_trace_to_json_value(trace_event));
    let overflow = trace.len().saturating_sub(CONTROL_LOOP_TRACE_CAPACITY);
    if overflow > 0 {
        trace.drain(0..overflow);
    }
    report.insert(
        "scheduler_control_loop_decision_trace_v1".to_string(),
        Value::Array(trace),
    );
    report.insert(
        "scheduler_control_loop_outputs_v1".to_string(),
        runtime_control_loop_output_to_json_value(control_loop_output),
    );
    write_runtime_tuning_report_json(report_path, report)
}
