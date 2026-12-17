//! Prepared-segment pool sizing and guard helpers.

use std::collections::VecDeque;

use crate::error::{DcqError, Result};
use crate::prepare::PreparedSegment;

/// Inputs for roll-guard sizing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RollGuardInput {
    /// p99 ingress rate in bytes/us.
    pub ingress_rate_bytes_per_us_p99: f64,
    /// p99 segment prepare latency in microseconds.
    pub segment_prepare_p99_us: u64,
    /// Roll guard safety factor (>= 1.0).
    pub roll_guard_safety_factor: f64,
    /// Minimum roll guard bytes.
    pub roll_guard_bytes_min: u64,
    /// Maximum roll guard bytes.
    pub roll_guard_bytes_max: u64,
    /// Maximum uncommitted bytes bound.
    pub max_uncommitted_bytes_max: u64,
    /// Optional commit max bytes (0 => disabled).
    pub commit_max_bytes: u64,
}

/// Configuration for prepared-segment pool behavior.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PreparedPoolConfig {
    /// Minimum prepared segments to keep available.
    pub prepared_segments_min: u64,
    /// Maximum prepared segments to keep available.
    pub prepared_segments_max: u64,
    /// Enable adaptive target updates.
    pub prepared_segments_dynamic_enabled: bool,
    /// Whether this run is certified.
    pub certified: bool,
    /// Expected peak ingest throughput.
    pub expected_peak_ingest_bytes_per_sec: u64,
    /// Roll-guard safety factor.
    pub roll_guard_safety_factor: f64,
    /// Measured p99 prepare latency.
    pub segment_prepare_p99_us: u64,
    /// Segment capacity.
    pub segment_capacity_bytes: u64,
}

/// Inputs for runtime roll/commit-group decisioning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentRollInput {
    /// Whether `segment_roll_time` has elapsed for the active segment.
    pub roll_time_elapsed: bool,
    /// Whether a commit group is currently open.
    pub commit_group_open: bool,
    /// Remaining writable bytes in the active segment.
    pub open_segment_remaining_bytes: u64,
    /// Effective roll-guard threshold.
    pub roll_guard_bytes_effective: u64,
    /// Current structurally sealed end bytes for active segment.
    pub sealed_end_bytes: u64,
    /// Current committed end bytes for active segment.
    pub committed_end_bytes: u64,
}

/// Runtime action required to satisfy roll semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentRollAction {
    /// No roll action required for current state.
    Continue,
    /// Seal/submit durability first, then retry roll decision.
    SealAndBarrierThenRoll,
    /// Roll immediately before admitting further records.
    RollBeforeAdmit,
}

/// In-memory prepared-segment pool.
#[derive(Debug)]
pub struct PreparedSegmentPool {
    config: PreparedPoolConfig,
    prepared_segments_min_floor: u64,
    prepared_segments_target: u64,
    queue: VecDeque<PreparedSegment>,
    ingest_started: bool,
    roll_wait_timeouts_total: u64,
}

impl PreparedSegmentPool {
    /// Create a validated prepared-segment pool.
    pub fn new(config: PreparedPoolConfig) -> Result<Self> {
        if config.prepared_segments_min < 2 {
            return Err(DcqError::InvalidFormat(
                "prepared_segments_min",
                "must be >= 2",
            ));
        }
        if config.prepared_segments_min > config.prepared_segments_max {
            return Err(DcqError::InvalidFormat(
                "prepared_segments_min",
                "must be <= prepared_segments_max",
            ));
        }

        let prepared_segments_min_floor = compute_prepared_segments_min_floor(
            config.expected_peak_ingest_bytes_per_sec,
            config.roll_guard_safety_factor,
            config.segment_prepare_p99_us,
            config.segment_capacity_bytes,
        )?;
        if config.certified && prepared_segments_min_floor > config.prepared_segments_max {
            return Err(DcqError::FailClosed(
                "prepared_segments_min_floor exceeds prepared_segments_max",
            ));
        }

        let prepared_segments_target = config
            .prepared_segments_min
            .max(prepared_segments_min_floor)
            .min(config.prepared_segments_max);

        Ok(Self {
            config,
            prepared_segments_min_floor,
            prepared_segments_target,
            queue: VecDeque::new(),
            ingest_started: false,
            roll_wait_timeouts_total: 0,
        })
    }

    /// Return configured min floor.
    pub const fn prepared_segments_min_floor(&self) -> u64 {
        self.prepared_segments_min_floor
    }

    /// Return current target.
    pub const fn prepared_segments_target(&self) -> u64 {
        self.prepared_segments_target
    }

    /// Number of currently prepared segments.
    pub fn prepared_segments_available(&self) -> u64 {
        self.queue.len() as u64
    }

    /// Mark ingest as started.
    pub fn mark_ingest_started(&mut self) {
        self.ingest_started = true;
    }

    /// Publish a prepared segment into the pool.
    ///
    /// In certified runs and after ingest starts, pool refills must come from
    /// pre-provisioned segments. This method enforces only capacity and lets
    /// caller enforce source policy.
    pub fn publish_prepared(&mut self, prepared: PreparedSegment) -> Result<()> {
        if self.prepared_segments_available() >= self.config.prepared_segments_max {
            return Err(DcqError::ResourceExhausted(
                "prepared segment pool is at max capacity",
            ));
        }
        self.queue.push_back(prepared);
        Ok(())
    }

    /// Pop one segment for activation.
    pub fn take_for_activation(&mut self) -> Option<PreparedSegment> {
        self.queue.pop_front()
    }

    /// Update dynamic target via clamp(min, max, computed_target).
    pub fn update_dynamic_target(&mut self, computed_target: u64) -> u64 {
        if self.config.prepared_segments_dynamic_enabled {
            self.prepared_segments_target = computed_target.clamp(
                self.config.prepared_segments_min,
                self.config.prepared_segments_max,
            );
        }
        self.prepared_segments_target
    }

    /// Telemetry-only roll wait timeout counter.
    pub fn record_roll_wait_timeout(&mut self) -> u64 {
        self.roll_wait_timeouts_total = self.roll_wait_timeouts_total.saturating_add(1);
        self.roll_wait_timeouts_total
    }

    /// Return current roll-wait timeout total.
    pub const fn roll_wait_timeouts_total(&self) -> u64 {
        self.roll_wait_timeouts_total
    }

    /// Enforce roll-guard exhaustion hard-stop rule.
    pub fn enforce_roll_guard(
        &self,
        open_segment_remaining_bytes: u64,
        roll_guard_bytes_effective: u64,
    ) -> Result<()> {
        if self.prepared_segments_available() < self.config.prepared_segments_min
            && open_segment_remaining_bytes <= roll_guard_bytes_effective
        {
            return Err(DcqError::HardStop(
                "prepared-segment pool exhausted inside roll guard",
            ));
        }
        Ok(())
    }

    /// Evaluate runtime roll action with fail-closed starvation handling.
    ///
    /// This enforces:
    /// - commit groups never split across segment boundaries;
    /// - roll-time and roll-guard roll triggers;
    /// - no roll while `sealed_end_bytes > committed_end_bytes`;
    /// - immediate hard-stop on roll starvation (no waiting).
    pub fn decide_roll_action(&self, input: SegmentRollInput) -> Result<SegmentRollAction> {
        let roll_guard_triggered =
            input.open_segment_remaining_bytes <= input.roll_guard_bytes_effective;
        let roll_required = input.roll_time_elapsed || roll_guard_triggered;
        if !roll_required {
            return Ok(SegmentRollAction::Continue);
        }

        if roll_guard_triggered {
            self.enforce_roll_guard(
                input.open_segment_remaining_bytes,
                input.roll_guard_bytes_effective,
            )?;
        }

        if input.commit_group_open || input.sealed_end_bytes > input.committed_end_bytes {
            return Ok(SegmentRollAction::SealAndBarrierThenRoll);
        }

        if self.prepared_segments_available() == 0 {
            return Err(DcqError::HardStop(
                "PAUSED_ROLL_STARVATION: roll required with no prepared segment available",
            ));
        }

        Ok(SegmentRollAction::RollBeforeAdmit)
    }

    /// Return true when steady-state hot-path segment creation is disallowed.
    pub fn hot_path_creation_forbidden(&self, in_maintenance_window: bool) -> bool {
        if !self.ingest_started {
            return false;
        }
        if self.config.certified {
            return true;
        }
        !in_maintenance_window
    }
}

/// Compute `roll_guard_bytes_effective`.
///
/// Formula:
/// `clamp(min, max, ingress_rate * prepare_p99 * safety_factor)`, then clamp
/// upward to satisfy uncommitted bounds.
pub fn compute_roll_guard_bytes_effective(input: RollGuardInput) -> Result<u64> {
    if input.roll_guard_safety_factor < 1.0 {
        return Err(DcqError::InvalidFormat(
            "roll_guard_safety_factor",
            "must be >= 1.0",
        ));
    }
    if input.roll_guard_bytes_min == 0 {
        return Err(DcqError::InvalidFormat(
            "roll_guard_bytes_min",
            "must be > 0",
        ));
    }
    if input.roll_guard_bytes_min > input.roll_guard_bytes_max {
        return Err(DcqError::InvalidFormat(
            "roll_guard_bytes_min",
            "must be <= roll_guard_bytes_max",
        ));
    }

    let raw = (input.ingress_rate_bytes_per_us_p99
        * input.segment_prepare_p99_us as f64
        * input.roll_guard_safety_factor)
        .ceil();
    let mut effective = raw as u64;
    effective = effective.clamp(input.roll_guard_bytes_min, input.roll_guard_bytes_max);

    let mut required = input.max_uncommitted_bytes_max;
    if input.commit_max_bytes > 0 {
        required = required.max(
            input
                .max_uncommitted_bytes_max
                .saturating_add(2 * input.commit_max_bytes),
        );
    }
    Ok(effective.max(required))
}

/// Compute a conservative prepared-segment minimum floor.
///
/// This uses bytes-at-risk while preparing the next segment:
/// `expected_peak_ingest_bytes_per_sec * segment_prepare_p99_us / 1e6 * safety_factor`,
/// then converts bytes to segments and requires one extra prepared segment.
pub fn compute_prepared_segments_min_floor(
    expected_peak_ingest_bytes_per_sec: u64,
    roll_guard_safety_factor: f64,
    segment_prepare_p99_us: u64,
    segment_capacity_bytes: u64,
) -> Result<u64> {
    if roll_guard_safety_factor < 1.0 {
        return Err(DcqError::InvalidFormat(
            "roll_guard_safety_factor",
            "must be >= 1.0",
        ));
    }
    if segment_capacity_bytes == 0 {
        return Err(DcqError::InvalidFormat(
            "segment_capacity_bytes",
            "must be > 0",
        ));
    }
    let bytes_at_risk = (expected_peak_ingest_bytes_per_sec as f64
        * (segment_prepare_p99_us as f64 / 1_000_000.0)
        * roll_guard_safety_factor)
        .ceil() as u64;

    let segments_covering_risk = if bytes_at_risk == 0 {
        1
    } else {
        bytes_at_risk.div_ceil(segment_capacity_bytes)
    };
    Ok((segments_covering_risk + 1).max(2))
}
