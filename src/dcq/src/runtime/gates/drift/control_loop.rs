use super::*;

pub(in crate::runtime::gates) fn resolve_runtime_drift_recheck_due(
    certified_requested: bool,
    last_check_seconds: u64,
    now_seconds: u64,
    cadence_seconds: u64,
) -> Result<bool> {
    let elapsed = now_seconds
        .checked_sub(last_check_seconds)
        .ok_or(DcqError::FailClosed(
            "runtime drift tick monotonic clock regression detected",
        ))?;
    if !certified_requested {
        return Ok(runtime_drift_recheck_due(last_check_seconds, now_seconds));
    }
    if elapsed < cadence_seconds {
        return Ok(false);
    }
    if elapsed > cadence_seconds {
        return Err(DcqError::FailClosed(
            "certified runtime drift recheck cadence miss detected",
        ));
    }
    Ok(true)
}

pub(in crate::runtime::gates) struct StorageTimingInput {
    pub(in crate::runtime::gates) flush_floor_p99_us: Option<u64>,
    pub(in crate::runtime::gates) measured: Option<crate::storage::BarrierTiming>,
}

pub(in crate::runtime::gates) fn resolve_runtime_control_loop_output(
    cert_profile: Option<&StorageProfile>,
    scheduler_mode: SchedulerMode,
    shared_vcpu_profile: bool,
    scheduler_thresholds: SchedulerThresholds,
    scheduler_signals: SchedulerSignals,
    timing: StorageTimingInput,
    control_loop_mode_state: &mut RuntimeControlLoopModeState,
) -> Result<RuntimeControlLoopOutput> {
    let defaults = cert_profile.map(|profile| &profile.defaults);
    let flush_floor_p99_us = timing
        .flush_floor_p99_us
        .max(timing.measured.map(|v| v.clean_floor_us));
    let commit_default = timing
        .measured
        .map_or(DEFAULT_COMMIT_MAX_DELAY_US_RESOLVED, |v| {
            v.commit_max_delay_us
        });
    let durability_default = timing
        .measured
        .map_or(DEFAULT_DURABILITY_MAX_DELAY_US_RESOLVED, |v| {
            v.durability_max_delay_us
        });

    let mut commit_max_delay_us_resolved =
        default_u64_from_profile(defaults, "commit_max_delay_us", commit_default)?;
    if commit_max_delay_us_resolved == 0 {
        commit_max_delay_us_resolved = commit_default;
    }
    let commit_max_delay_us_max = commit_max_delay_us_resolved;

    let mut commit_max_records_resolved = default_u64_from_profile(
        defaults,
        "commit_max_records",
        DEFAULT_COMMIT_MAX_RECORDS_RESOLVED,
    )?;
    if commit_max_records_resolved == 0 {
        commit_max_records_resolved = 1;
    }

    let max_uncommitted = default_u64_from_profile(
        defaults,
        "max_uncommitted_bytes",
        DEFAULT_MAX_UNCOMMITTED_BYTES_RESOLVED,
    )?;
    let max_uncommitted_min = default_u64_from_profile(defaults, "max_uncommitted_bytes_min", 1)?;
    let max_uncommitted_max = default_u64_from_profile(
        defaults,
        "max_uncommitted_bytes_max",
        max_uncommitted.max(max_uncommitted_min),
    )?;
    let mut max_uncommitted_bytes_resolved = clamp_u64_with_bounds(
        max_uncommitted,
        max_uncommitted_min,
        max_uncommitted_max,
        "max_uncommitted_bytes",
    )?;

    let mut durability_max_delay =
        default_u64_from_profile(defaults, "durability_max_delay_us", durability_default)?;
    if durability_max_delay == 0 {
        durability_max_delay = durability_default;
    }
    let durability_max_delay_min =
        default_u64_from_profile(defaults, "durability_max_delay_us_min", 1)?;
    let durability_max_delay_max = default_u64_from_profile(
        defaults,
        "durability_max_delay_us_max",
        durability_max_delay.max(durability_max_delay_min),
    )?;
    let mut durability_max_delay_us_resolved = clamp_u64_with_bounds(
        durability_max_delay,
        durability_max_delay_min,
        durability_max_delay_max,
        "durability_max_delay_us",
    )?;

    let mut configured_writeback_max = default_u64_from_profile(
        defaults,
        "writeback_max_bytes_per_sec",
        DEFAULT_WRITEBACK_MAX_BYTES_PER_SEC_EFFECTIVE,
    )?;
    let writeback_max_bytes_per_sec_min = default_u64_from_profile(
        defaults,
        "writeback_max_bytes_per_sec_min",
        configured_writeback_max,
    )?;
    let writeback_max_bytes_per_sec_max = default_u64_from_profile(
        defaults,
        "writeback_max_bytes_per_sec_max",
        configured_writeback_max.max(writeback_max_bytes_per_sec_min),
    )?;
    if writeback_max_bytes_per_sec_min > writeback_max_bytes_per_sec_max {
        return Err(DcqError::InvalidFormat(
            "writeback_max_bytes_per_sec_[min|max]",
            "must satisfy min <= max",
        ));
    }
    configured_writeback_max = configured_writeback_max.clamp(
        writeback_max_bytes_per_sec_min,
        writeback_max_bytes_per_sec_max,
    );
    let proactive_writeback_window_bytes =
        default_u64_from_profile(defaults, "proactive_writeback_window_bytes", 0)?;

    if shared_vcpu_profile && scheduler_mode == SchedulerMode::Recovery {
        // Registered devices keep their measured delays until requalification.
        if timing.measured.is_none() {
            commit_max_delay_us_resolved = commit_max_delay_us_resolved.saturating_div(2).max(1);
            durability_max_delay_us_resolved = durability_max_delay_us_resolved
                .saturating_div(2)
                .max(durability_max_delay_min);
        }
        commit_max_records_resolved = commit_max_records_resolved.saturating_div(2).max(1);
        max_uncommitted_bytes_resolved = max_uncommitted_bytes_resolved
            .saturating_div(2)
            .max(max_uncommitted_min);
    }
    if let Some(flush_floor_p99_us) = flush_floor_p99_us {
        if flush_floor_p99_us > commit_max_delay_us_max
            || flush_floor_p99_us > durability_max_delay_max
        {
            return Err(DcqError::FailClosed(
                "flush_floor_p99_us exceeds configured control-loop delay bounds",
            ));
        }
        commit_max_delay_us_resolved = commit_max_delay_us_resolved.max(flush_floor_p99_us);
        durability_max_delay_us_resolved = durability_max_delay_us_resolved.max(flush_floor_p99_us);
    }

    // A scheduler gap can exceed the pacing limit even in normal scheduler mode.
    let throttled_trigger =
        shared_vcpu_profile && throttled_control_trigger(scheduler_thresholds, scheduler_signals);
    let oscillation_trigger = shared_vcpu_profile
        && (scheduler_mode == SchedulerMode::Degraded || scheduler_mode == SchedulerMode::Recovery)
        && oscillation_control_trigger(scheduler_thresholds, scheduler_signals);
    let (throttled_mode, oscillation_mode) = update_control_loop_mode_state(
        control_loop_mode_state,
        shared_vcpu_profile,
        throttled_trigger,
        oscillation_trigger,
    );
    if shared_vcpu_profile && (throttled_mode || oscillation_mode) {
        max_uncommitted_bytes_resolved = max_uncommitted_max;
        if timing.measured.is_none() {
            durability_max_delay_us_resolved = durability_max_delay_max;
        }
    }

    // Enforce dirty-headroom coupling off the writer hot path.
    if shared_vcpu_profile {
        let max_uncommitted_budget = scheduler_signals
            .dirty_headroom_bytes
            .saturating_sub(proactive_writeback_window_bytes);
        if max_uncommitted_budget >= max_uncommitted_min {
            max_uncommitted_bytes_resolved =
                max_uncommitted_bytes_resolved.min(max_uncommitted_budget);
        }
    }
    let coupling_satisfied = validate_dirty_headroom_coupling(
        max_uncommitted_bytes_resolved,
        proactive_writeback_window_bytes,
        scheduler_signals.dirty_headroom_bytes,
    )
    .is_ok();
    let pause_admissions = shared_vcpu_profile
        && (scheduler_signals.dirty_headroom_bytes < scheduler_thresholds.dirty_headroom_min_bytes
            || !coupling_satisfied);

    let mut writeback_max_bytes_per_sec_effective = if throttled_mode || oscillation_mode {
        0
    } else {
        configured_writeback_max
    };
    if pause_admissions {
        writeback_max_bytes_per_sec_effective = writeback_max_bytes_per_sec_max;
    }
    if commit_max_delay_us_resolved > commit_max_delay_us_max
        || durability_max_delay_us_resolved < durability_max_delay_min
        || durability_max_delay_us_resolved > durability_max_delay_max
    {
        return Err(DcqError::FailClosed(
            "runtime control-loop resolved delays drifted outside configured bounds",
        ));
    }

    if timing.measured.is_some_and(|loaded| {
        loaded.durability_max_delay_us != durability_max_delay_us_resolved
            || loaded.commit_max_delay_us != commit_max_delay_us_resolved
    }) {
        return Err(DcqError::FailClosed(
            "changed storage timing requires drained and qualified registration",
        ));
    }

    Ok(RuntimeControlLoopOutput {
        commit_max_delay_us_resolved,
        commit_max_records_resolved,
        max_uncommitted_bytes_resolved,
        durability_max_delay_us_resolved,
        writeback_max_bytes_per_sec_effective,
        oscillation_mode,
        pause_admissions,
    })
}

pub(crate) fn throttled_control_trigger(
    scheduler_thresholds: SchedulerThresholds,
    scheduler_signals: SchedulerSignals,
) -> bool {
    let barrier_latency_trigger =
        scheduler_thresholds
            .p99_commit_latency_us_max
            .is_some_and(|max| {
                scheduler_signals
                    .barrier_duration_p99_us
                    .is_some_and(|p99| p99 > max)
            });
    let scheduler_gap_trigger = scheduler_thresholds
        .p99_commit_latency_us_max
        .is_some_and(|max| {
            scheduler_signals
                .scheduler_gap_us
                .is_some_and(|gap_us| gap_us > max)
                || scheduler_signals
                    .wake_to_run_p99_us
                    .is_some_and(|wake_to_run_p99_us| wake_to_run_p99_us > max)
        });

    scheduler_signals
        .cpu_throttle_ratio
        .is_some_and(|value| value >= scheduler_thresholds.cpu_throttle_ratio_full_threshold)
        || scheduler_signals
            .steal_ratio
            .is_some_and(|value| value >= scheduler_thresholds.steal_ratio_threshold)
        || scheduler_signals
            .cpu_pressure_full_avg10
            .is_some_and(|value| value >= scheduler_thresholds.cpu_pressure_full_avg10_threshold)
        || scheduler_signals
            .io_pressure_full_avg10
            .is_some_and(|value| value >= scheduler_thresholds.io_pressure_full_avg10_threshold)
        || barrier_latency_trigger
        || scheduler_gap_trigger
}

pub(crate) fn oscillation_control_trigger(
    scheduler_thresholds: SchedulerThresholds,
    scheduler_signals: SchedulerSignals,
) -> bool {
    let barrier_latency_trigger =
        scheduler_thresholds
            .p99_commit_latency_us_max
            .is_some_and(|max| {
                scheduler_signals
                    .barrier_duration_p99_us
                    .is_some_and(|p99| p99 > max)
            });
    let lag_trigger = scheduler_thresholds.lag_high_records.is_some_and(|max| {
        scheduler_signals
            .tailer_lag_records
            .is_some_and(|lag| lag > max)
    });

    barrier_latency_trigger && lag_trigger
}

fn update_control_loop_mode_state(
    state: &mut RuntimeControlLoopModeState,
    shared_vcpu_profile: bool,
    throttled_trigger: bool,
    oscillation_trigger: bool,
) -> (bool, bool) {
    if !shared_vcpu_profile {
        *state = RuntimeControlLoopModeState::default();
        return (false, false);
    }

    if throttled_trigger {
        state.throttled_trigger_streak = state.throttled_trigger_streak.saturating_add(1);
        state.throttled_clear_streak = 0;
    } else {
        state.throttled_trigger_streak = 0;
        if state.throttled_active {
            state.throttled_clear_streak = state.throttled_clear_streak.saturating_add(1);
        } else {
            state.throttled_clear_streak = 0;
        }
    }
    if !state.throttled_active
        && state.throttled_trigger_streak >= CONTROL_LOOP_CONSECUTIVE_WINDOW_MIN
    {
        state.throttled_active = true;
        state.throttled_clear_streak = 0;
    } else if state.throttled_active
        && !throttled_trigger
        && state.throttled_clear_streak >= CONTROL_LOOP_CLEAR_DWELL_WINDOW_MIN
    {
        state.throttled_active = false;
        state.throttled_trigger_streak = 0;
        state.throttled_clear_streak = 0;
    }

    if oscillation_trigger {
        state.oscillation_trigger_streak = state.oscillation_trigger_streak.saturating_add(1);
        state.oscillation_clear_streak = 0;
    } else {
        state.oscillation_trigger_streak = 0;
        if state.oscillation_active && state.oscillation_dwell_remaining == 0 {
            state.oscillation_clear_streak = state.oscillation_clear_streak.saturating_add(1);
        } else if !state.oscillation_active {
            state.oscillation_clear_streak = 0;
        }
    }
    if !state.oscillation_active
        && state.oscillation_trigger_streak >= CONTROL_LOOP_CONSECUTIVE_WINDOW_MIN
    {
        state.oscillation_active = true;
        state.oscillation_dwell_remaining = CONTROL_LOOP_OSCILLATION_DWELL_WINDOWS;
        state.oscillation_clear_streak = 0;
    } else if state.oscillation_active
        && state.oscillation_dwell_remaining == 0
        && !oscillation_trigger
        && state.oscillation_clear_streak >= CONTROL_LOOP_CLEAR_DWELL_WINDOW_MIN
    {
        state.oscillation_active = false;
        state.oscillation_trigger_streak = 0;
        state.oscillation_clear_streak = 0;
    }
    if state.oscillation_active && state.oscillation_dwell_remaining > 0 {
        state.oscillation_dwell_remaining = state.oscillation_dwell_remaining.saturating_sub(1);
    }

    (state.throttled_active, state.oscillation_active)
}
