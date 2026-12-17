//! Shared-vCPU scheduler-aware control-loop helpers.

use std::collections::VecDeque;

use crate::error::{DcqError, Result};

/// Scheduler thresholds from profile defaults.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SchedulerThresholds {
    /// CPU PSI some avg10 threshold.
    pub cpu_pressure_some_avg10_threshold: f64,
    /// CPU PSI full avg10 threshold.
    pub cpu_pressure_full_avg10_threshold: f64,
    /// IO PSI some avg10 threshold.
    pub io_pressure_some_avg10_threshold: f64,
    /// IO PSI full avg10 threshold.
    pub io_pressure_full_avg10_threshold: f64,
    /// CPU throttle ratio threshold.
    pub cpu_throttle_ratio_full_threshold: f64,
    /// Steal ratio threshold.
    pub steal_ratio_threshold: f64,
    /// Dirty headroom minimum bytes.
    pub dirty_headroom_min_bytes: u64,
    /// Optional p99 commit-latency ceiling for recovery-mode trigger.
    pub p99_commit_latency_us_max: Option<u64>,
    /// Optional tailer-lag high cursor for recovery-mode trigger.
    pub lag_high_records: Option<u64>,
}

/// Scheduler signals snapshot.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SchedulerSignals {
    /// Optional CPU PSI some avg10.
    pub cpu_pressure_some_avg10: Option<f64>,
    /// Optional CPU PSI full avg10.
    pub cpu_pressure_full_avg10: Option<f64>,
    /// Optional IO PSI some avg10.
    pub io_pressure_some_avg10: Option<f64>,
    /// Optional IO PSI full avg10.
    pub io_pressure_full_avg10: Option<f64>,
    /// Optional CPU throttle ratio.
    pub cpu_throttle_ratio: Option<f64>,
    /// Optional steal ratio.
    pub steal_ratio: Option<f64>,
    /// Dirty headroom bytes currently available.
    pub dirty_headroom_bytes: u64,
    /// Optional observed barrier duration p95 in microseconds.
    pub barrier_duration_p95_us: Option<u64>,
    /// Optional observed barrier duration p99 in microseconds.
    pub barrier_duration_p99_us: Option<u64>,
    /// Optional observed tailer lag in records.
    pub tailer_lag_records: Option<u64>,
    /// Optional observed scheduler blackout gap (`G_us`) in microseconds.
    pub scheduler_gap_us: Option<u64>,
    /// Optional observed wake-to-run p99 latency in microseconds.
    pub wake_to_run_p99_us: Option<u64>,
}

/// Scheduler control decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerMode {
    /// Normal mode.
    Normal,
    /// Degraded/shared-vCPU constrained mode.
    Degraded,
    /// Recovery mode driven by lag/commit-latency pressure.
    Recovery,
}

fn psi_available(signals: SchedulerSignals) -> bool {
    signals.cpu_pressure_some_avg10.is_some()
        || signals.cpu_pressure_full_avg10.is_some()
        || signals.io_pressure_some_avg10.is_some()
        || signals.io_pressure_full_avg10.is_some()
}

fn cgroup_cpu_available(signals: SchedulerSignals) -> bool {
    signals.cpu_throttle_ratio.is_some()
}

/// Return whether PSI thresholds are exceeded.
pub fn scheduler_psi_threshold_exceeded(
    thresholds: SchedulerThresholds,
    signals: SchedulerSignals,
) -> bool {
    signals.cpu_pressure_some_avg10.unwrap_or(0.0) >= thresholds.cpu_pressure_some_avg10_threshold
        || signals.cpu_pressure_full_avg10.unwrap_or(0.0)
            >= thresholds.cpu_pressure_full_avg10_threshold
        || signals.io_pressure_some_avg10.unwrap_or(0.0)
            >= thresholds.io_pressure_some_avg10_threshold
        || signals.io_pressure_full_avg10.unwrap_or(0.0)
            >= thresholds.io_pressure_full_avg10_threshold
}

/// Return whether recovery thresholds are exceeded.
pub fn scheduler_recovery_threshold_exceeded(
    thresholds: SchedulerThresholds,
    signals: SchedulerSignals,
) -> bool {
    let commit_latency_exceeded = thresholds
        .p99_commit_latency_us_max
        .is_some_and(|max| signals.barrier_duration_p99_us.is_some_and(|p99| p99 > max));
    let lag_exceeded = thresholds
        .lag_high_records
        .is_some_and(|max| signals.tailer_lag_records.is_some_and(|lag| lag > max));
    commit_latency_exceeded || lag_exceeded
}

/// Return whether scheduler inputs are blind due to missing PSI/cgroup CPU signals.
///
/// This helper models the mandatory `scheduler_signal_blind` state: when either
/// PSI or cgroup CPU signal family is unavailable, maintenance roles must yield.
pub fn scheduler_signal_blind(signals: SchedulerSignals) -> bool {
    !psi_available(signals) || !cgroup_cpu_available(signals)
}

/// Evaluate scheduler mode with certified fail-closed behavior.
pub fn evaluate_scheduler_mode(
    certified: bool,
    thresholds: SchedulerThresholds,
    signals: SchedulerSignals,
) -> Result<SchedulerMode> {
    if certified {
        let psi_available = psi_available(signals);
        let cgroup_cpu_available = cgroup_cpu_available(signals);
        if !psi_available && !cgroup_cpu_available {
            return Ok(SchedulerMode::Degraded);
        }
        if !psi_available || !cgroup_cpu_available {
            return Err(DcqError::FailClosed(
                "certified shared-vCPU scheduler requires both PSI and cgroup CPU signals unless both are unavailable",
            ));
        }
    }
    if scheduler_recovery_threshold_exceeded(thresholds, signals) {
        return Ok(SchedulerMode::Recovery);
    }
    if signals.dirty_headroom_bytes < thresholds.dirty_headroom_min_bytes {
        return Ok(SchedulerMode::Degraded);
    }

    let degraded = scheduler_psi_threshold_exceeded(thresholds, signals)
        || signals.cpu_throttle_ratio.unwrap_or(0.0)
            >= thresholds.cpu_throttle_ratio_full_threshold
        || signals.steal_ratio.unwrap_or(0.0) >= thresholds.steal_ratio_threshold;

    Ok(if degraded {
        SchedulerMode::Degraded
    } else {
        SchedulerMode::Normal
    })
}

/// Shared-vCPU maintenance role identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerMaintenanceRole {
    /// Disk-budget emergency actions.
    DiskBudgetEmergency,
    /// Scrubber deadline compliance work.
    ScrubberDeadline,
    /// Pruning work to maintain configured headroom.
    PruningHeadroom,
    /// Cache eviction constrained behind downstream ACK.
    CacheEvictionBehindDownstreamAck,
    /// Manifest maintenance work.
    ManifestMaintenance,
}

/// One-tick pending work snapshot for maintenance roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SchedulerMaintenanceRequests {
    /// Disk-budget emergency work is pending.
    pub disk_budget_emergency: bool,
    /// Scrubber deadline compliance work is pending.
    pub scrubber_deadline: bool,
    /// Pruning work to maintain retention headroom is pending.
    pub pruning_headroom: bool,
    /// Cache-eviction work is pending and downstream ACK constraints are met.
    pub cache_eviction_behind_downstream_ack: bool,
    /// Manifest maintenance work is pending.
    pub manifest_maintenance: bool,
}

/// Inputs for deterministic maintenance-role scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerMaintenanceInput {
    /// True when both PSI and cgroup CPU signals are unavailable.
    pub cpu_signals_unavailable: bool,
    /// True when scheduler signal inputs are unavailable/partial.
    pub scheduler_signal_blind: bool,
    /// True when any PSI threshold is exceeded.
    pub psi_threshold_exceeded: bool,
    /// Pending role work for this tick.
    pub requests: SchedulerMaintenanceRequests,
}

/// Select one maintenance role using deterministic priority ordering.
///
/// Priority order:
/// 1. disk-budget emergency
/// 2. scrubber deadline
/// 3. pruning headroom
/// 4. cache eviction behind downstream ACK
/// 5. manifest maintenance
///
/// Yield rules:
/// - when `cpu_signals_unavailable`, `scheduler_signal_blind`, or
///   `psi_threshold_exceeded` is true, only disk-budget emergency and scrubber
///   deadline work may proceed.
pub fn select_scheduler_maintenance_role(
    input: SchedulerMaintenanceInput,
) -> Option<SchedulerMaintenanceRole> {
    if input.requests.disk_budget_emergency {
        return Some(SchedulerMaintenanceRole::DiskBudgetEmergency);
    }

    let must_yield = input.cpu_signals_unavailable
        || input.scheduler_signal_blind
        || input.psi_threshold_exceeded;
    if must_yield {
        return input
            .requests
            .scrubber_deadline
            .then_some(SchedulerMaintenanceRole::ScrubberDeadline);
    }

    if input.requests.scrubber_deadline {
        return Some(SchedulerMaintenanceRole::ScrubberDeadline);
    }
    if input.requests.pruning_headroom {
        return Some(SchedulerMaintenanceRole::PruningHeadroom);
    }
    if input.requests.cache_eviction_behind_downstream_ack {
        return Some(SchedulerMaintenanceRole::CacheEvictionBehindDownstreamAck);
    }
    if input.requests.manifest_maintenance {
        return Some(SchedulerMaintenanceRole::ManifestMaintenance);
    }
    None
}

/// Decision trace event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerDecisionTrace {
    /// Timestamp in ns.
    pub ts_ns: u64,
    /// Selected mode.
    pub mode: SchedulerMode,
    /// Short reason label from a static set.
    pub reason: &'static str,
    /// Previous mode when this event represents a transition.
    pub previous_mode: Option<SchedulerMode>,
    /// Whether this event crossed mode from `previous_mode` to `mode`.
    pub mode_transition: bool,
    /// Selected maintenance role for this control tick.
    pub selected_maintenance_role: Option<SchedulerMaintenanceRole>,
    /// Input `cpu.pressure some avg10` as basis points.
    pub input_cpu_pressure_some_avg10_bps: Option<u64>,
    /// Input `cpu.pressure full avg10` as basis points.
    pub input_cpu_pressure_full_avg10_bps: Option<u64>,
    /// Input `io.pressure some avg10` as basis points.
    pub input_io_pressure_some_avg10_bps: Option<u64>,
    /// Input `io.pressure full avg10` as basis points.
    pub input_io_pressure_full_avg10_bps: Option<u64>,
    /// Input `cpu_throttle_ratio` as basis points.
    pub input_cpu_throttle_ratio_bps: Option<u64>,
    /// Input `steal_ratio` as basis points.
    pub input_steal_ratio_bps: Option<u64>,
    /// Input `cpu_signals_unavailable` state.
    pub input_cpu_signals_unavailable: bool,
    /// Input `scheduler_signal_blind` state.
    pub input_scheduler_signal_blind: bool,
    /// Input dirty headroom bytes.
    pub input_dirty_headroom_bytes: u64,
    /// Output `commit_max_delay_us_resolved`.
    pub output_commit_max_delay_us_resolved: u64,
    /// Output `commit_max_records_resolved`.
    pub output_commit_max_records_resolved: u64,
    /// Output `max_uncommitted_bytes_resolved`.
    pub output_max_uncommitted_bytes_resolved: u64,
    /// Output `durability_max_delay_us_resolved`.
    pub output_durability_max_delay_us_resolved: u64,
    /// Output `writeback_max_bytes_per_sec_effective`.
    pub output_writeback_max_bytes_per_sec_effective: u64,
    /// Output `oscillation_mode`.
    pub output_oscillation_mode: bool,
    /// Output ingest-admission pause guard.
    pub output_pause_admissions: bool,
}

/// Fixed-size decision trace ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerDecisionRing {
    capacity: usize,
    entries: VecDeque<SchedulerDecisionTrace>,
}

impl SchedulerDecisionRing {
    /// Create ring with fixed capacity.
    pub fn new(capacity: usize) -> Result<Self> {
        if capacity == 0 {
            return Err(DcqError::InvalidFormat(
                "decision_trace_capacity",
                "must be > 0",
            ));
        }
        Ok(Self {
            capacity,
            entries: VecDeque::with_capacity(capacity),
        })
    }

    /// Push one decision.
    pub fn push(&mut self, event: SchedulerDecisionTrace) {
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(event);
    }

    /// Snapshot events in chronological order.
    pub fn snapshot(&self) -> Vec<SchedulerDecisionTrace> {
        self.entries.iter().cloned().collect()
    }

    /// Latest decision trace event, if any.
    pub fn latest(&self) -> Option<&SchedulerDecisionTrace> {
        self.entries.back()
    }
}
